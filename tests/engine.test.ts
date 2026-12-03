// The masking engine on its own: keys, values, formats, restore, tool output shapes.

import { describe, expect, test } from 'claude-code/testing'

import { buildConfig } from '../hooks/engine/config'
import { profileForCommand, profileForPath } from '../hooks/engine/filetypes'
import { KeyClassifier, looksSecret, shouldMask, tailStrength } from '../hooks/engine/keys'
import { Masker } from '../hooks/engine/masker'
import { Counter, OutputMasker, type FileProbe } from '../hooks/engine/output'
import { RestoreError, restoreContent, restoreEdit } from '../hooks/engine/restore'
import { FIXTURES } from './fixtures'

const PH = '***MASKED***'
const SECRET = /Fixture-[A-Za-z0-9-]+|continued-15/g

/** Token-shaped strings are built at run time so the repository holds none. */
const join = (...parts: string[]) => parts.join('')

function configWith(data: Record<string, unknown>) {
  return buildConfig([{ data, source: 'test', trusted: true }])
}

describe('keys', () => {
  const k = new KeyClassifier()

  test('strong keys', () => {
    for (const key of [
      'password', 'DB_PASSWORD', 'dbPassword', 'db.password', 'passwd', 'pwd', 'DB_PASS', 'secret',
      'client_secret', 'clientSecret', 'SECRET_KEY', 'api_key', 'apiKey', 'API-KEY', 'apikey',
      'access_token', 'accessToken', 'refresh_token', 'token', 'GITHUB_TOKEN', '_authToken', 'private_key',
      'privateKey', 'license_key', 'licenseKey', 'LICENCE_KEY', 'serial_key', 'product_key', 'activation_code',
      'aws_secret_access_key', 'javax.jdo.option.ConnectionPassword', 'fs.s3a.secret.key', 'requirepass',
      'masterauth', 'passphrase', 'credentials', 'AccountKey', 'app_key', 'pin', 'secret_id',
    ]) {
      expect(k.classify(key), key).toBe('strong')
    }
  })

  test('weak keys', () => {
    for (const key of ['key', 'license', 'auth', 'signature', 'salt']) expect(k.classify(key), key).toBe('weak')
  })

  test('keys that name no secret', () => {
    for (const key of [
      'username', 'host', 'url', 'name', 'public_key', 'publicKey', 'cache_key', 'sort_key', 'token_url',
      'TOKEN_URL', 'password_min_length', 'PASSWORD_MIN_LENGTH', 'password_file', 'secret_name', 'auth_url',
      'token_type', 'max_tokens', 'tokenizer', 'keyboard', 'passport', 'bypass', 'secretKeyRef',
      'api_key_header', 'key_id', 'license_id', 'auth_enabled', 'password_policy', 'author',
    ]) {
      expect(k.classify(key), key).toBeNull()
    }
  })

  test('extra and ignored keys', () => {
    const cfg = configWith({ extra_sensitive_keys: ['vault_path'], ignore_keys: ['api-key'] })
    const custom = new KeyClassifier(cfg.extraSensitiveKeys, cfg.ignoreKeys)
    expect(custom.classify('MY_VAULT_PATH')).toBe('strong')
    expect(custom.classify('api_key')).toBeNull()
  })

  test('tail strength', () => {
    expect(tailStrength('DB_PASSWORD')).toBe('strong')
    expect(tailStrength('api_key')).toBe('strong')
    expect(tailStrength('HTTPPasswordMgr')).toBeNull()
  })
})

describe('values', () => {
  test('references, dummies, paths and formats are left alone', () => {
    for (const v of [
      '', '  ', 'true', 'false', 'null', 'none', '${DB_PASSWORD}', '$DB_PASSWORD', '{{ secrets.token }}',
      '${{ secrets.TOKEN }}', '%(password)s', '@db.password@', '!secret db_password', 'your-api-key-here',
      'changeme', '<your-token>', 'xxxx', '/run/secrets/db_password', '~/.ssh/id_rsa', '%s:%s', '{0}:{1}', '0',
      '1', "ENV['DB_PASSWORD']", 'process.env.DB_PASSWORD', PH,
    ]) {
      expect(shouldMask(v, 'strong', PH), JSON.stringify(v)).toBe(false)
    }
  })

  test('secret values are masked', () => {
    for (const v of ['hunter2', 'p@ss w0rd', '123456', 's3cr3t!', 'x']) expect(shouldMask(v, 'strong', PH), v).toBe(true)
    expect(shouldMask('changeme', 'strong', PH, false)).toBe(true)
  })

  test('the shape test for weak keys', () => {
    expect(looksSecret('ABCD-EFGH-IJKL-MNOP')).toBe(true)
    expect(looksSecret('a8f5f167f44f4964e6c998dee827110c')).toBe(true)
    for (const v of ['MIT', 'Apache-2.0', 'GPL-3.0-or-later', 'dark', 'com.example.feature.name']) {
      expect(looksSecret(v), v).toBe(false)
    }
  })
})

describe('fixtures', () => {
  const m = new Masker()

  function check(name: string, opts: { profile?: string; keep?: string[]; hidden?: string[] } = {}) {
    const text = FIXTURES[name]!
    const profile = profileForPath(name, text)
    if (opts.profile) expect(profile, name).toBe(opts.profile)
    const res = m.mask(text, profile)
    expect(res.text.match(SECRET), `${name} leaked:\n${res.text}`).toBeNull()
    for (const h of opts.hidden ?? []) expect(res.text, name).not.toContain(h)
    for (const keep of opts.keep ?? []) expect(res.text, `${name} lost ${keep}`).toContain(keep)
    expect(res.text.split('\n').length, `line count of ${name}`).toBe(text.split('\n').length)
    expect(res.findings.length).toBeGreaterThan(0)
    return res
  }

  test('.env', () => {
    check('sample.env', {
      profile: 'env',
      keep: [
        'APP_NAME=demo-app', 'DB_HOST=127.0.0.1', 'DB_USERNAME=app', 'REDIS_PASSWORD=\n', 'PASSWORD_MIN_LENGTH=12',
        'TOKEN_URL=https://auth.example.com/oauth/token', 'SESSION_SECRET=${SESSION_SECRET_FROM_VAULT}',
        'STRIPE_KEY=your-stripe-key-here', `DB_PASSWORD=${PH}`, `# DB_PASSWORD=${PH}`, `postgres://app:${PH}@db:5432/app`,
        `export JWT_SECRET="${PH}"`, `MAIL_PASSWORD='${PH}'`,
      ],
      hidden: ['FIXT-URE6-LICE-NSE7', 'Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MA'],
    })
  })

  test('.properties', () => {
    check('application.properties', {
      profile: 'properties',
      keep: [
        'spring.datasource.username=root', 'app.license=Apache-2.0', 'app.feature.enabled=true', 'app.next=visible',
        `spring.mail.password : ${PH}`, `app.security.jwt-secret ${PH}`,
      ],
      hidden: ['FIXT-PROP-LICE-NSE1'],
    })
  })

  test('Maven settings.xml', () => {
    check('settings.xml', {
      profile: 'xml',
      keep: [
        '<username>deployer</username>', `<password>${PH}</password>`, `<passphrase><![CDATA[${PH}]]></passphrase>`,
        '<db.url>jdbc:postgresql://localhost/app</db.url>',
      ],
    })
  })

  test('web.config', () => {
    check('web.config', {
      profile: 'xml',
      keep: ['<add key="Theme" value="dark"/>', `<add key="ApiKey" value="${PH}"/>`, `User Id=sa;Password=${PH};`, `userName="mailer" password="${PH}"`],
      hidden: ['FIXT-WEBC-ONFI-G032'],
    })
  })

  test('Hadoop site XML', () => check('hive-site.xml', { keep: ['<value>hive</value>', `<value>${PH}</value>`] }))

  test('appsettings.json', () => {
    check('appsettings.json', {
      profile: 'json',
      keep: ['"license": "MIT"', '"Issuer": "demo"', '"Port": 587', '"ExpiryMinutes": 60'],
      hidden: ['482913'],
    })
  })

  test('YAML', () => {
    check('application.yml', { profile: 'yaml', keep: [`password: ${PH}   # rotated monthly`, 'client-id: demo-client', 'port: 8080', 'username: app'] })
  })

  test('docker-compose', () => check('docker-compose.yml', { keep: ['POSTGRES_USER: app', '- LOG_LEVEL=info'] }))

  test('Kubernetes Secret', () => {
    const res = check('k8s/secret.yaml', { keep: ['name: app-secrets', 'value: debug', 'type: Opaque'] })
    expect(res.text).not.toContain('YXBwLXVzZXI=')
    expect(res.text).not.toContain('Rml4dHVyZS1LOHMtRGF0YS04MQ==')
  })

  test('ini', () => check('config.ini', { profile: 'conf', keep: ['host = localhost', 'timeout = 30', `password = ${PH} ; inline comment`] }))
  test('.npmrc', () => check('.npmrc', { keep: ['registry=https://registry.npmjs.org/', 'always-auth=true'] }))
  test('.netrc', () => check('.netrc', { profile: 'netrc', keep: [`login deploy password ${PH}`] }))
  test('.pgpass', () => check('.pgpass', { profile: 'pgpass', keep: [`db.example.com:5432:app:app:${PH}`] }))

  test('Python source', () => {
    check('settings.py', {
      profile: 'text',
      keep: [
        'API_TOKEN = os.environ["API_TOKEN"]', 'def login(user, password):', 'check_password(password, user.password_hash)',
        'raise ValueError("bad password")', 'token = generate_token(user)', 'password: str', 'api_key: Optional[str] = None',
        '"HOST": "db"',
      ],
    })
  })

  test('masking twice changes nothing', () => {
    const once = m.mask(FIXTURES['sample.env']!, 'env').text
    const twice = m.mask(once, 'env')
    expect(twice.text).toBe(once)
    expect(twice.findings).toHaveLength(0)
  })
})

describe('formats', () => {
  const m = new Masker()
  const mask = (text: string, profile: Parameters<Masker['mask']>[1] = 'text') => m.mask(text, profile).text

  test('private key blocks', () => {
    const body = [0, 1, 2, 3, 4].map(i => `MIIEvQIBADANBgkqhkiG9w0BAQEFAASC${i}`).join('\n')
    const text = `-----BEGIN RSA PRIVATE KEY-----\n${body}\n-----END RSA PRIVATE KEY-----\nafter`
    const out = mask(text)
    expect(out).not.toContain('MIIEvQ')
    expect(out).toContain('-----BEGIN RSA PRIVATE KEY-----')
    expect(out).toContain('after')
    expect(out.split('\n').length).toBe(text.split('\n').length)
    expect(mask('Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4\nZm9vYmFyYmF6cXV4Zm9vYmFyYmF6\n-----END PRIVATE KEY-----\n')).not.toContain('Zm9v')
    expect(mask('{"private_key_pem": "-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADAN\\n-----END PRIVATE KEY-----\\n"}', 'json')).not.toContain('MIIEvQ')
    const cert = '-----BEGIN CERTIFICATE-----\nMIIDdzCCAl+gAwIBAgIE\n-----END CERTIFICATE-----\n'
    expect(mask(cert)).toBe(cert)
  })

  test('token formats', () => {
    for (const tok of [
      join('AKIA', 'IOSFODNN7', 'EXAMPLE'), join('ghp_', 'a'.repeat(36)), join('github_pat_', 'B'.repeat(30)),
      join('glpat-', 'c'.repeat(20)), join('xoxb-', '123456789012-', 'abcdefghij'), join('AIza', 'S'.repeat(35)),
      join('sk_', 'live_', 'd'.repeat(24)), join('sk-', 'ant-', 'e'.repeat(30)), join('sk-', 'proj-', 'f'.repeat(40)),
      join('hf_', 'g'.repeat(34)), join('npm_', 'h'.repeat(36)),
      join('eyJhbGciOiJIUzI1NiJ9', '.', 'eyJzdWIiOiIxMjM0NTY3ODkwIn0', '.', 'dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U'),
    ]) {
      const out = mask(`value: ${tok} and more`)
      expect(out, tok).not.toContain(tok)
      expect(out).toContain('and more')
    }
    expect(mask(`notify: ${join('https://hooks.slack.com/services/', 'T00000000/B00000000/', 'X'.repeat(24))}`)).toContain(
      `https://hooks.slack.com/services/${PH}`,
    )
  })

  test('URLs and connection strings', () => {
    expect(mask('mongodb+srv://admin:Top-Secret-1@cluster0.example.net/db')).toBe(`mongodb+srv://admin:${PH}@cluster0.example.net/db`)
    expect(mask('https://user:${PASS}@host')).toBe('https://user:${PASS}@host')
    const q = mask('https://api.example.com/v1?api_key=QWERTY123456&page=2')
    expect(q).toContain(`api_key=${PH}`)
    expect(q).toContain('page=2')
    const cs = mask('cs = "Data Source=srv;Initial Catalog=db;User ID=sa;Password=Pa55w0rd!;"')
    expect(cs).toContain(`Password=${PH};`)
    expect(cs).toContain('User ID=sa')
    expect(mask('DSN: host=db port=5432 dbname=app user=app password=Pg-Secret-9')).not.toContain('Pg-Secret-9')
  })

  test('headers and command lines', () => {
    const curl = mask("curl -H 'Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345' -u admin:CurlPass1 https://x")
    expect(curl).not.toContain('abcdefghijklmnopqrstuvwxyz012345')
    expect(curl).not.toContain('CurlPass1')
    const cli = mask('mysql --password=CliPass1 -h db\nmytool --api-key CliKey2 --verbose')
    expect(cli).not.toContain('CliPass1')
    expect(cli).not.toContain('CliKey2')
    expect(cli).toContain('--verbose')
    expect(mask('  --password PASSWORD   the password')).toBe('  --password PASSWORD   the password')
    const docker = mask('docker run -e DB_PASSWORD=RunPass1 -e LOG_LEVEL=debug image')
    expect(docker).toContain(`DB_PASSWORD=${PH}`)
    expect(docker).toContain('LOG_LEVEL=debug')
  })

  test('literals in code', () => {
    const cases: [string, string][] = [
      ['password = "hunter2"', `password = "${PH}"`],
      ["const apiKey = 'Abc123Xyz';", `const apiKey = '${PH}';`],
      ['$db_password = "p4ss";', `$db_password = "${PH}";`],
      ["define('DB_PASSWORD', 'wp-secret');", `define('DB_PASSWORD', '${PH}');`],
      ['props.setPassword("javaSecret")', `props.setPassword("${PH}")`],
      ['os.environ["API_TOKEN"] = "envtok"', `os.environ["API_TOKEN"] = "${PH}"`],
    ]
    for (const [src, expected] of cases) expect(mask(src), src).toBe(expected)
  })

  test('code that only looks like a credential', () => {
    for (const src of [
      'if token.token_type.endswith("attrtext"):', 'nobody = pwd.getpwnam("nobody")[2]',
      'authorization = self.headers.get("authorization")', "__all__ = ('Context', 'ContextVar', 'Token', 'copy_context')",
      "'HTTPPasswordMgr', 'HTTPPasswordMgrWithDefaultRealm',", 'elif token == "async":',
      "credentials = '{0}:{1}'.format(user, passwd)", '    authkey=process.current_process().authkey,',
      'password = get_password()', 'keyring.get_password("my-service", "alice")',
      "const level = token.readonly ? 'Read only token' : 'Publish token'",
      '<input type="password" name="password" placeholder="Password">', '"password": "Password"', 'password: string;',
      'def __init__(self, passwd=None):', 'COREPACK_ENABLE_AUTO_PIN=1', "log.info('token', 'creating')",
      "this.npm.config.delete('_token', 'user')",
    ]) {
      expect(mask(src), src).toBe(src)
    }
  })

  test('custom patterns and placeholder', () => {
    const custom = new Masker(configWith({ extra_patterns: [{ name: 'acme', regex: 'ACME-(?P<secret>[A-Z0-9]{12})' }] }))
    expect(custom.mask('id ACME-ABCDEF123456 end').text).toBe(`id ACME-${PH} end`)
    expect(new Masker(configWith({ placeholder: '<hidden>' })).mask('PASSWORD=x1', 'env').text).toBe('PASSWORD=<hidden>')
  })

  test('CRLF line endings', () => {
    expect(mask('DB_PASSWORD=crlfpass\r\nHOST=x\r\n', 'env')).toBe(`DB_PASSWORD=${PH}\r\nHOST=x\r\n`)
  })
})

describe('profiles', () => {
  test('by path', () => {
    const cases: Record<string, string> = {
      '.env': 'env', '.env.local': 'env', 'prod.env': 'env', '.env.example': 'env', 'app.env.production': 'env',
      'application.properties': 'properties', 'config.yml': 'yaml', 'a/b/settings.xml': 'xml', 'web.config': 'xml',
      'appsettings.json': 'json', 'setup.cfg': 'conf', 'pyproject.toml': 'conf', '.npmrc': 'conf', '.netrc': 'netrc',
      '.pgpass': 'pgpass', 'main.py': 'text', 'README.md': 'text', 'terraform.tfstate': 'json', 'values.yaml.j2': 'yaml',
    }
    for (const [path, profile] of Object.entries(cases)) expect(profileForPath(path), path).toBe(profile)
    expect(profileForPath('credentials', '[default]\naws_access_key_id = x\n')).toBe('conf')
    expect(profileForPath('config', '<configuration/>')).toBe('xml')
  })

  test('by command', () => {
    expect(profileForCommand('cat .env')).toBe('env')
    expect(profileForCommand('cat config/app.yml config/db.xml')).toBe('auto')
    expect(profileForCommand('printenv')).toBe('env')
    expect(profileForCommand('kubectl get secret app -o yaml')).toBe('auto')
    expect(profileForCommand("cat 'my dir/.env'")).toBe('env')
    expect(profileForCommand('ls -la')).toBe('text')
  })
})

describe('restore', () => {
  const REAL = 'DB_HOST=localhost\nDB_PASSWORD=hunter2\nAPI_KEY=abc123secret\nDEBUG=true\n'
  const masked = new Masker().mask(REAL, 'env').text

  test('Write keeps masked lines', () => {
    const next = `DB_HOST=db.internal\nDB_PASSWORD=${PH}\nAPI_KEY=${PH}\nDEBUG=false\nNEW=1\n`
    expect(restoreContent(REAL, masked, next, PH)).toBe('DB_HOST=db.internal\nDB_PASSWORD=hunter2\nAPI_KEY=abc123secret\nDEBUG=false\nNEW=1\n')
    expect(restoreContent(REAL, masked, `API_KEY=${PH}\nDB_PASSWORD=${PH}\n`, PH)).toBe('API_KEY=abc123secret\nDB_PASSWORD=hunter2\n')
    expect(restoreContent(REAL, masked, 'A=1\n', PH)).toBe('A=1\n')
  })

  test('Write of an unknown masked line is refused', () => {
    let err: unknown
    try {
      restoreContent(REAL, masked, `OTHER_SECRET=${PH}\n`, PH)
    } catch (e) {
      err = e
    }
    expect(err).toBeInstanceOf(RestoreError)
    expect((err as RestoreError).unresolved).toEqual([`OTHER_SECRET=${PH}`])
  })

  test('Edit renames and swaps', () => {
    expect(restoreEdit(REAL, masked, `DB_PASSWORD=${PH}`, `DATABASE_PASSWORD=${PH}`, PH)).toEqual([
      'DB_PASSWORD=hunter2',
      'DATABASE_PASSWORD=hunter2',
    ])
    expect(restoreEdit(REAL, masked, `DB_PASSWORD=${PH}\nAPI_KEY=${PH}`, `API_KEY=${PH}\nDB_PASSWORD=${PH}`, PH)).toEqual([
      'DB_PASSWORD=hunter2\nAPI_KEY=abc123secret',
      'API_KEY=abc123secret\nDB_PASSWORD=hunter2',
    ])
    expect(restoreEdit(REAL, masked, 'DEBUG=true', `DEBUG=true\nDB_PASSWORD=${PH}`, PH)[1]).toBe('DEBUG=true\nDB_PASSWORD=hunter2')
    expect(() => restoreEdit(REAL, masked, `NOPE=${PH}`, 'X', PH)).toThrow()
  })

  test('Edit in a CRLF file', () => {
    const real = REAL.replace(/\n/g, '\r\n')
    const m = new Masker().mask(real, 'env').text
    expect(restoreEdit(real, m, `DB_PASSWORD=${PH}\nAPI_KEY=`, `PW=${PH}\nAPI_KEY=`, PH)).toEqual(['DB_PASSWORD=hunter2\nAPI_KEY=', 'PW=hunter2\nAPI_KEY='])
  })

  test('YAML block scalars', () => {
    const real = 'key: |\n  line-one\n  line-two\nother: 1\n'
    const m = new Masker().mask(real, 'yaml').text
    expect(m).not.toContain('line-one')
    expect(restoreContent(real, m, m.replace('other: 1', 'other: 2'), PH)).toBe('key: |\n  line-one\n  line-two\nother: 2\n')
  })
})

describe('tool output', () => {
  const files = new Set(['/proj/.env', '/proj/config/app.yml'])
  const probe: FileProbe = async paths => new Set(paths.filter(p => files.has(p)))
  const out = new OutputMasker(new Masker(), '/proj', probe)
  const YAML = 'spring:\n  datasource:\n    password: dbpass\n'

  test('a Read result keeps its line numbers', async () => {
    const c = new Counter()
    const text = '     1\tDB_HOST=localhost\n     2\tDB_PASSWORD=hunter2\n     3\tAPI_KEY=abc123secretvalue'
    const masked = await out.maskToolText(text, { tool: 'Read', input: { file_path: '/proj/.env' } }, c)
    expect(masked).toBe(`     1\tDB_HOST=localhost\n     2\tDB_PASSWORD=${PH}\n     3\tAPI_KEY=${PH}`)
    expect(c.count).toBe(2)
  })

  test('a YAML file read with line numbers is masked as YAML', async () => {
    const text = YAML.trimEnd().split('\n').map((l, i) => `${i + 1}→${l}`).join('\n')
    const masked = await out.maskToolText(text, { tool: 'Read', input: { file_path: '/proj/config/app.yml' } }, new Counter())
    expect(masked).toBe(`1→spring:\n2→  datasource:\n3→    password: ${PH}`)
  })

  test('cat output takes the profile of the file', async () => {
    const masked = await out.maskToolText(YAML, { tool: 'Bash', input: { command: 'cat config/app.yml' } }, new Counter())
    expect(masked).toBe(`spring:\n  datasource:\n    password: ${PH}\n`)
  })

  test('grep output is masked per file', async () => {
    const stdout = './config/app.yml:3:    password: dbpass\n./.env:2:DB_PASSWORD=hunter2'
    const masked = await out.maskToolText(stdout, { tool: 'Bash', input: { command: 'grep -rn password .' } }, new Counter())
    expect(masked).toBe(`./config/app.yml:3:    password: ${PH}\n./.env:2:DB_PASSWORD=${PH}`)
    const grep = await out.maskToolText('.env:2:DB_PASSWORD=hunter2\nconfig/app.yml:3:    password: dbpass', { tool: 'Grep', input: { path: '/proj' } }, new Counter())
    expect(grep).toBe(`.env:2:DB_PASSWORD=${PH}\nconfig/app.yml:3:    password: ${PH}`)
  })

  test('git diff', async () => {
    const stdout =
      'diff --git a/config/app.yml b/config/app.yml\n--- a/config/app.yml\n+++ b/config/app.yml\n' +
      '@@ -1,3 +1,3 @@\n spring:\n   datasource:\n-    password: oldpass\n+    password: newpass\n'
    const masked = await out.maskToolText(stdout, { tool: 'Bash', input: { command: 'git diff' } }, new Counter())
    expect(masked).not.toContain('oldpass')
    expect(masked).not.toContain('newpass')
    expect(masked).toContain(`-    password: ${PH}`)
    expect(masked).toContain(`+    password: ${PH}`)
  })

  test('an attached file is masked as the file it names', () => {
    const text =
      'Called the Read tool with the following input: {"file_path":"/proj/.env"}\n' +
      'Result of calling the Read tool:\n     1\tDB_HOST=localhost\n     2\tDB_PASSWORD=hunter2'
    const masked = out.maskAttachmentText(text, new Counter())
    expect(masked).toContain(`     2\tDB_PASSWORD=${PH}`)
    expect(masked).toContain('{"file_path":"/proj/.env"}')
  })

  test('excluded paths are left alone', async () => {
    const cfg = configWith({ exclude_paths: ['*.env'] })
    const excluded = new OutputMasker(new Masker(cfg), '/proj', probe)
    const text = '     1\tDB_PASSWORD=hunter2'
    expect(await excluded.maskToolText(text, { tool: 'Read', input: { file_path: '/proj/.env' } }, new Counter())).toBe(text)
  })
})

describe('config', () => {
  test('a project config cannot switch masking off or weaken it', () => {
    const cfg = buildConfig([
      {
        data: { enabled: false, mask_prompts: false, exclude_paths: ['**'], ignore_keys: ['password'], extra_sensitive_keys: ['acme_id'] },
        source: 'project',
        trusted: false,
      },
    ])
    expect(cfg.enabled).toBe(true)
    expect(cfg.maskPrompts).toBe(true)
    expect(cfg.excludePaths).toEqual([])
    expect(cfg.ignoreKeys).toEqual([])
    expect(cfg.extraSensitiveKeys).toEqual(['acmeid'])
    expect(cfg.warnings.length).toBe(2)
  })

  test('the user config can trust the project config', () => {
    const cfg = buildConfig([
      { data: { trust_project_config: true }, source: 'user', trusted: true },
      { data: { exclude_paths: ['tests/fixtures/**'] }, source: 'project', trusted: false },
    ])
    expect(cfg.excludePaths).toEqual(['tests/fixtures/**'])
  })

  test('the environment switch wins', () => {
    expect(buildConfig([], true).enabled).toBe(false)
  })
})
