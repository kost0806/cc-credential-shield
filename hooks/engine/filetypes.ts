// Pick a parsing profile from a file name (and, if needed, its content).
//
// Profiles:
//   env         .env files and shell-style KEY=VALUE files
//   properties  Java .properties (key=value, key: value, key value)
//   conf        ini / cfg / conf / toml / npmrc and similar
//   yaml        YAML
//   xml         XML (Maven settings.xml, web.config, plist, Hadoop *-site.xml ...)
//   json        JSON
//   netrc       .netrc / _netrc
//   pgpass      .pgpass (host:port:db:user:password)
//   htpasswd    .htpasswd (user:hash)
//   text        anything else: source code, docs, logs, command output
//   auto        config-like text of unknown format (KV + XML + JSON rules)

export type Profile =
  | 'env' | 'properties' | 'conf' | 'yaml' | 'xml' | 'json'
  | 'netrc' | 'pgpass' | 'htpasswd' | 'text' | 'auto'

export const PROFILES: readonly Profile[] = [
  'env', 'properties', 'conf', 'yaml', 'xml', 'json', 'netrc', 'pgpass', 'htpasswd', 'text', 'auto',
]

export const CONFIG_PROFILES: ReadonlySet<Profile> = new Set<Profile>(['env', 'properties', 'conf', 'yaml', 'auto'])

export function isProfile(value: unknown): value is Profile {
  return typeof value === 'string' && (PROFILES as readonly string[]).includes(value)
}

const EXACT_NAMES: Readonly<Record<string, Profile>> = {
  '.env': 'env',
  '.envrc': 'env',
  '.flaskenv': 'env',
  env: 'env',
  '.netrc': 'netrc',
  _netrc: 'netrc',
  '.pgpass': 'pgpass',
  'pgpass.conf': 'pgpass',
  '.htpasswd': 'htpasswd',
  htpasswd: 'htpasswd',
  '.npmrc': 'conf',
  '.yarnrc': 'conf',
  '.pypirc': 'conf',
  '.gitconfig': 'conf',
  '.git-credentials': 'text',
  '.s3cfg': 'conf',
  '.boto': 'conf',
  '.my.cnf': 'conf',
  '.pip.conf': 'conf',
  'pip.conf': 'conf',
  'pip.ini': 'conf',
  credentials: 'conf',
  config: 'conf',
  '.dockercfg': 'json',
  '.bowerrc': 'json',
  'gradle.properties': 'properties',
  'local.properties': 'properties',
  dockerfile: 'text',
  containerfile: 'text',
  vagrantfile: 'text',
}

const EXTENSIONS: Readonly<Record<string, Profile>> = {
  '.env': 'env',
  '.properties': 'properties',
  '.props': 'properties',
  '.ini': 'conf',
  '.cfg': 'conf',
  '.conf': 'conf',
  '.cnf': 'conf',
  '.toml': 'conf',
  '.tfvars': 'conf',
  '.hcl': 'conf',
  '.editorconfig': 'conf',
  '.service': 'conf',
  '.desktop': 'conf',
  '.yaml': 'yaml',
  '.yml': 'yaml',
  '.xml': 'xml',
  '.plist': 'xml',
  '.pom': 'xml',
  '.xaml': 'xml',
  '.csproj': 'xml',
  '.vbproj': 'xml',
  '.fsproj': 'xml',
  '.targets': 'xml',
  '.nuspec': 'xml',
  '.wsdl': 'xml',
  '.xsd': 'xml',
  '.jnlp': 'xml',
  '.launch': 'xml',
  '.json': 'json',
  '.jsonc': 'json',
  '.json5': 'json',
  '.tfstate': 'json',
  '.ipynb': 'json',
  '.webmanifest': 'json',
  '.har': 'json',
}

const TEMPLATE_SUFFIXES = [
  '.example', '.sample', '.template', '.tmpl', '.tpl', '.dist', '.default',
  '.defaults', '.bak', '.orig', '.old', '.local', '.j2', '.jinja', '.jinja2', '.erb',
]

function own<T>(table: Readonly<Record<string, T>>, key: string): T | undefined {
  return Object.prototype.hasOwnProperty.call(table, key) ? table[key] : undefined
}

export function basename(path: string): string {
  const p = path.replace(/\\/g, '/').replace(/\/+$/, '')
  const i = p.lastIndexOf('/')
  return i === -1 ? p : p.slice(i + 1)
}

export function dirname(path: string): string {
  const p = path.replace(/\\/g, '/')
  const i = p.lastIndexOf('/')
  if (i === -1) return '.'
  return i === 0 ? '/' : p.slice(0, i)
}

/** Like os.path.splitext: leading dots do not start an extension. */
export function extname(base: string): string {
  let lead = 0
  while (lead < base.length && base[lead] === '.') lead++
  const i = base.lastIndexOf('.')
  return i >= lead ? base.slice(i) : ''
}

function sniff(content: string | null | undefined): Profile | null {
  if (!content) return null
  const head = content.replace(/^[\uFEFF \t\r\n]+/, '').slice(0, 200)
  if (head.startsWith('<')) return 'xml'
  if (head.startsWith('{') || head.startsWith('[')) {
    // "[section]" is ini, "[{" / "[\"" / "[1" is JSON
    const first = head.split(/\r?\n/)[0] ?? ''
    if (head.startsWith('[') && /^\[[A-Za-z0-9_. -]+\]\s*$/.test(first)) return 'conf'
    return 'json'
  }
  return null
}

/** The profile for `path` (`content` is used to sniff ambiguous files). */
export function profileForPath(path: string | null | undefined, content?: string | null, override?: Profile | null): Profile {
  if (override) return override
  if (!path) return sniff(content) ?? 'text'
  const base = basename(path).toLowerCase()
  const exact = own(EXACT_NAMES, base)
  if (exact !== undefined) {
    if (exact === 'conf' && (base === 'config' || base === 'credentials')) return sniff(content) ?? 'conf'
    return exact
  }
  // .env.local, .env.production, prod.env, app.env.example ...
  if (base.startsWith('.env') || base.endsWith('.env') || /\.env\.[\w.-]+$/.test(base)) return 'env'
  for (const suffix of TEMPLATE_SUFFIXES) {
    if (base.endsWith(suffix) && base.length > suffix.length) {
      const inner = profileForPath(base.slice(0, -suffix.length), content)
      if (inner !== 'text') return inner
    }
  }
  const ext = extname(base)
  if (ext === '.config') return sniff(content) ?? 'xml' // web.config / app.config are XML
  const byExt = own(EXTENSIONS, ext)
  if (byExt !== undefined) return byExt
  if (base.endsWith('.properties.xml')) return 'xml'
  if ((ext === '' || ext === '.txt' || ext === '.local' || ext === '.dist') && content !== undefined && content !== null) {
    return sniff(content) ?? 'text'
  }
  return 'text'
}

// --- shell commands -------------------------------------------------------------

const ENV_DUMP =
  /(?:^|[;&|]\s*|\bsudo\s+)(?:env|printenv|export\s+-p|export|set|declare\s+-[a-z]*x[a-z]*|compgen\s+-v)\s*(?:$|[;&|>])/
const CONFIG_DUMP = new RegExp(
  String.raw`\b(?:docker\s+(?:inspect|compose\s+config|config\s+inspect|secret\s+inspect)` +
    String.raw`|kubectl\s+(?:get|describe)\b[^|;&]*\b(?:secrets?|configmaps?|cm)\b` +
    String.raw`|kubectl\s+get\b[^|;&]*-o\s*(?:yaml|json)` +
    String.raw`|helm\s+(?:get\s+values|get\s+all|template)` +
    String.raw`|(?:heroku|fly|flyctl|railway)\s+(?:config|secrets)` +
    String.raw`|vercel\s+env|netlify\s+env|doppler\s+secrets|aws\s+(?:configure|secretsmanager|ssm)` +
    String.raw`|gcloud\s+secrets|az\s+keyvault|vault\s+(?:kv|read)|op\s+(?:read|item)` +
    String.raw`|git\s+config\b[^|;&]*(?:--list|-l\b|--get)` +
    String.raw`|terraform\s+(?:show|output|state)` +
    String.raw`|npm\s+config\s+(?:list|ls|get)|pip\s+config\s+list|composer\s+config)`,
)

/** A POSIX-ish shell word splitter (shlex.split); null when quotes do not close. */
export function shellWords(command: string): string[] | null {
  const words: string[] = []
  let cur = ''
  let inWord = false
  let i = 0
  while (i < command.length) {
    const c = command[i]!
    if (c === '\\') {
      if (i + 1 < command.length) {
        cur += command[i + 1]
        inWord = true
        i += 2
        continue
      }
      return null
    }
    if (c === "'") {
      const end = command.indexOf("'", i + 1)
      if (end === -1) return null
      cur += command.slice(i + 1, end)
      inWord = true
      i = end + 1
      continue
    }
    if (c === '"') {
      let j = i + 1
      let buf = ''
      while (j < command.length && command[j] !== '"') {
        if (command[j] === '\\' && j + 1 < command.length && '\\"$`\n'.includes(command[j + 1]!)) {
          buf += command[j + 1]
          j += 2
          continue
        }
        buf += command[j]
        j++
      }
      if (j >= command.length) return null
      cur += buf
      inWord = true
      i = j + 1
      continue
    }
    if (/\s/.test(c)) {
      if (inWord) words.push(cur)
      cur = ''
      inWord = false
      i++
      continue
    }
    cur += c
    inWord = true
    i++
  }
  if (inWord) words.push(cur)
  return words
}

/** Guess a profile for the output of a shell command. */
export function profileForCommand(command: string | null | undefined): Profile {
  if (!command) return 'text'
  const profiles = new Set<Profile>()
  const tokens = shellWords(command) ?? command.split(/\s+/).filter(Boolean)
  for (const tok of tokens) {
    if (!tok || tok.startsWith('-') || tok.length > 512) continue
    const parts = tok.includes('=') && tok.includes('/') ? tok.split(/[=:]/) : [tok]
    for (const part of parts) {
      const base = basename(part)
      if (!base || (!base.includes('.') && own(EXACT_NAMES, base.toLowerCase()) === undefined)) continue
      const prof = profileForPath(part)
      if (prof !== 'text') profiles.add(prof)
    }
  }
  if (ENV_DUMP.test(command)) profiles.add('env')
  if (CONFIG_DUMP.test(command)) profiles.add('auto')
  if (profiles.size === 0) return 'text'
  if (profiles.size === 1) return [...profiles][0]!
  return 'auto'
}
