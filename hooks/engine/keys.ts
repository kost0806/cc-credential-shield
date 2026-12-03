// Decide whether a key / variable / element name holds a credential.
//
// classify(key) returns:
//   'strong' - the value is a secret whatever it looks like
//              (DB_PASSWORD, client_secret, licenseKey ...)
//   'weak'   - the value is a secret only if it *looks* like one
//              (key, license, auth ...); see looksSecret
//   null     - not a credential key

export type Strength = 'strong' | 'weak' | null

// Substrings that make a key sensitive wherever they appear. They are checked
// against every name segment and every pair of adjacent segments joined, so
// "api_key", "apiKey", "API-KEY" and "apikey" all hit "apikey".
export const STRONG_SUBSTRINGS: readonly string[] = [
  'password', 'passwd', 'passwort', 'passphrase', 'passcode', 'secret', 'credential',
  'apikey', 'privatekey', 'accesskey', 'secretkey', 'licensekey', 'licencekey',
  'licensecode', 'licencecode', 'serialkey', 'productkey', 'activationkey',
  'activationcode', 'registrationkey', 'registrationcode', 'signingkey',
  'encryptionkey', 'decryptionkey', 'masterkey', 'accountkey', 'storagekey',
  'sharedkey', 'subscriptionkey', 'consumerkey', 'appkey', 'authkey', 'sessionkey',
  'hmackey', 'webhookkey', 'authtoken', 'accesstoken', 'refreshtoken', 'requirepass',
  'masterauth',
]

// Whole segments that are sensitive on their own.
const STRONG_SEGMENTS = new Set([
  'pwd', 'pw', 'pass', 'pin', 'token', 'creds', 'otp', 'totp', 'psk', 'sas',
])

// Segments that are sensitive only when the value looks like a secret.
const WEAK_SEGMENTS = new Set([
  'key', 'keys', 'license', 'licence', 'auth', 'salt', 'signature', 'sig', 'cookie', 'cred',
])

// "<qualifier>_key" combinations that name something that is not a secret.
const NON_SECRET_KEY_QUALIFIERS = new Set([
  'public', 'pub', 'primary', 'foreign', 'sort', 'partition', 'cache', 'idempotency',
  'routing', 'object', 'lookup', 'map', 'dict', 'unique', 'composite', 'group', 'shard',
  'row', 'column', 'index', 'search', 'translation', 'i18n', 'message', 'bucket',
  'hash', 'dedup', 'dedupe', 'query', 'storage', 'cursor', 'react', 'list', 'entry',
  'item', 'hot', 'short', 'keyboard', 'press', 'range', 'media', 'child', 'parent',
  'natural', 'surrogate', 'candidate',
])

// If the last segment is one of these, the key describes *metadata about* a
// credential (its URL, length, file, expiry ...) rather than the credential.
const EXCLUDE_LAST = new Set([
  'url', 'uri', 'urls', 'endpoint', 'endpoints', 'host', 'hostname', 'port', 'path',
  'paths', 'file', 'files', 'filename', 'dir', 'directory', 'folder', 'type', 'types',
  'name', 'names', 'length', 'len', 'size', 'min', 'max', 'minimum', 'maximum',
  'policy', 'policies', 'expiry', 'expires', 'expiration', 'expire', 'ttl', 'timeout',
  'lifetime', 'header', 'headers', 'field', 'fields', 'param', 'params', 'parameter',
  'prefix', 'suffix', 'enabled', 'enable', 'disabled', 'disable', 'required',
  'require', 'regex', 'regexp', 'pattern', 'hint', 'label', 'prompt', 'placeholder',
  'format', 'algorithm', 'algo', 'alg', 'mode', 'location', 'ref', 'reference', 'env',
  'var', 'variable', 'source', 'provider', 'method', 'strategy', 'rotation', 'version',
  'count', 'validator', 'validation', 'link', 'page', 'route', 'reset', 'changed',
  'date', 'time', 'timestamp', 'at', 'region', 'namespace', 'manager', 'backend',
  'engine', 'mount', 'store', 'storage', 'arn', 'description', 'desc', 'comment',
  'help', 'message', 'msg', 'error', 'errors', 'title', 'text', 'example', 'level',
  'strength', 'complexity', 'attempts', 'retries', 'limit', 'chars', 'characters',
  'rules', 'rule', 'secure', 'httponly', 'samesite', 'domain', 'audience', 'issuer',
  'scope', 'scopes', 'claims', 'class', 'module', 'handler', 'callback', 'lifespan',
  'duration', 'interval', 'delay', 'flag', 'flags', 'option', 'options', 'schema',
  'kind', 'spec', 'status', 'state', 'visible', 'visibility', 'input',
  'button', 'icon', 'style', 'tooltip',
])

// Extra exclusions that only apply when the match is weak.
const EXCLUDE_LAST_WEAK = new Set(['id', 'ids', 'index', 'idx', 'alias', 'version', 'code'])

export function stripChars(s: string, chars: string): string {
  let a = 0
  let b = s.length
  while (a < b && chars.includes(s[a]!)) a++
  while (b > a && chars.includes(s[b - 1]!)) b--
  return s.slice(a, b)
}

export function normKey(key: string): string {
  return key.toLowerCase().replace(/[^a-z0-9]/g, '')
}

export function segments(key: string): string[] {
  const split = key.replace(/([a-z0-9])([A-Z])/g, '$1_$2').replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2')
  return split.toLowerCase().split(/[^a-z0-9]+/).filter(s => s !== '')
}

function segmentStrength(segs: readonly string[], i: number): Strength {
  const s = segs[i]!
  const joined = i + 1 < segs.length ? s + segs[i + 1] : s
  for (const sub of STRONG_SUBSTRINGS) {
    if (s.includes(sub) || joined.includes(sub)) return 'strong'
  }
  if (STRONG_SEGMENTS.has(s)) return 'strong'
  if (s.endsWith('token') && s.length > 5) return 'strong'
  if (WEAK_SEGMENTS.has(s)) {
    if ((s === 'key' || s === 'keys') && i > 0 && NON_SECRET_KEY_QUALIFIERS.has(segs[i - 1]!)) return null
    return 'weak'
  }
  return null
}

function classifyUncached(key: string, extra: readonly string[], ignore: ReadonlySet<string>): Strength {
  const raw = stripChars(key.trim(), '"\'`')
  const norm = normKey(raw)
  if (!norm || ignore.has(norm)) return null
  const segs = segments(raw)
  if (segs.length === 0) return null
  for (const word of extra) {
    if (norm.includes(word)) return 'strong'
  }
  let strength: Strength = null
  let sensitiveIdx = -1
  for (let i = 0; i < segs.length; i++) {
    const st = segmentStrength(segs, i)
    if (st === 'strong') {
      strength = 'strong'
      sensitiveIdx = i
    } else if (st === 'weak' && strength === null) {
      strength = 'weak'
      sensitiveIdx = i
    }
  }
  if (strength === null) return null
  const last = segs[segs.length - 1]!
  if (segs.length > 1 && sensitiveIdx !== segs.length - 1) {
    if (EXCLUDE_LAST.has(last)) return null
    if (strength === 'weak' && EXCLUDE_LAST_WEAK.has(last)) return null
  }
  return strength
}

/**
 * Strength of the *last* word of the name alone:
 * DB_PASSWORD -> strong, api_key -> strong, HTTPPasswordMgr -> null, ...PriorAuth -> weak.
 */
export function tailStrength(key: string): Strength {
  const segs = segments(stripChars(key.trim(), '"\'`'))
  if (segs.length === 0) return null
  const last = segs[segs.length - 1]!
  if (segs.length >= 2 && STRONG_SUBSTRINGS.includes(segs[segs.length - 2]! + last)) return 'strong'
  return segmentStrength([last], 0)
}

export class KeyClassifier {
  private readonly extra: readonly string[]
  private readonly ignore: ReadonlySet<string>
  private readonly cache = new Map<string, Strength>()

  constructor(extra: readonly string[] = [], ignore: Iterable<string> = []) {
    this.extra = extra
    this.ignore = new Set(ignore)
  }

  classify(key: string | null | undefined): Strength {
    if (key === null || key === undefined) return null
    const hit = this.cache.get(key)
    if (hit !== undefined) return hit
    const result = classifyUncached(key, this.extra, this.ignore)
    if (this.cache.size < 20000) this.cache.set(key, result)
    return result
  }
}

// --- value heuristics ---------------------------------------------------------

const LITERALS = new Set([
  'true', 'false', 'yes', 'no', 'on', 'off', 'null', 'nil', 'none', '~', 'undefined',
  'enabled', 'disabled', 'required', 'optional', '[]', '{}', "''", '""',
])

const REFERENCE = new RegExp(
  '^(?:' +
    [
      String.raw`\$\{\{.*\}\}`, // ${{ secrets.X }} (GitHub Actions)
      String.raw`\$\{[^}]*\}`, // ${VAR} / ${VAR:-default}
      String.raw`\$[A-Za-z_][A-Za-z0-9_]*`, // $VAR
      String.raw`\$\([^)]*\)`, // $(command)
      String.raw`\{\{.*\}\}`, // {{ template }}
      String.raw`\{%.*%\}`, // {% template %}
      String.raw`<%=?.*%>`, // ERB
      String.raw`%\([^)]+\)[sd]`, // %(name)s
      String.raw`%[A-Za-z_][A-Za-z0-9_]*%`, // %VAR% (Windows)
      String.raw`#\{[^}]*\}`, // #{expr}
      String.raw`@[A-Za-z_][\w.\-]*@`, // @maven.filter@
      String.raw`!(?:secret|Ref|Sub|GetAtt|ImportValue|env|ENV|env_var|include)\b.*`, // YAML tags
      String.raw`(?:process\.env|os\.environ|os\.getenv|getenv|System\.getenv|ENV\.fetch)\b.*`,
      String.raw`(?:ENV|env)\s*[\[(.].*`, // ENV['X'], env('X')
      String.raw`secretKeyRef\b.*`,
    ].join('|') +
    ')$',
)

const DUMMY = new RegExp(
  '^(?:' +
    [
      'x{3,}', 'X{3,}', String.raw`\*{3,}`, String.raw`\.{3}`, '…',
      String.raw`<[^<>\n]{1,60}>`, String.raw`\[[^\[\]\n]{1,60}\]`,
      String.raw`(?:your|enter|insert)[\s_\-.][\w\-. ]{1,40}`,
      String.raw`(?:change|replace|fill|update|set)[\s_\-]?(?:me|this|it)`,
      'placeholder', 'example', 'sample', 'dummy', 'redacted', 'todo', 'tbd', 'fixme',
    ].join('|') +
    ')$',
  'i',
)

// printf / str.format templates: "%s:%s", "{0}:{1}", "{}@{}"
const FORMAT_ONLY = /^(?:%[-+ #0-9.]*[sdrfxXi]|%\([\w]+\)[sd]|\{[\w.[\]]*(?::[^{}]*)?\}|[:@/ ._\-,;|])+$/

const GROUPED_KEY = /^[A-Za-z0-9]{4,}(?:-[A-Za-z0-9]{4,}){2,}$/

// A path to a key/secret file is not the secret itself: /run/secrets/db, ~/.ssh/id_rsa
const PATHLIKE = /^(?:~|\.{1,2}|\$\{[^}]+\}|[A-Za-z]:)?[/\\](?:[\w.\-@${}]+[/\\])+[\w.\-@${}]*$/

const HAS_SPACE = /\s/u
const HAS_DIGIT = /\p{Nd}/u
const HAS_ALPHA = /\p{L}/u
const HAS_ALNUM = /[\p{L}\p{N}]/u

export function isReference(value: string): boolean {
  return REFERENCE.test(value)
}

export function isDummy(value: string): boolean {
  return DUMMY.test(value)
}

/** Shape test used for weakly sensitive keys (key=, license=, auth= ...). */
export function looksSecret(value: string): boolean {
  const v = value.trim()
  if (v.length < 8 || HAS_SPACE.test(v)) return false
  if (GROUPED_KEY.test(v)) return true // XXXX-XXXX-XXXX style license keys
  if (v.length < 16) return false
  if (v.includes('.')) return false // versions, domains, dotted names (JWTs are caught by token patterns)
  return HAS_DIGIT.test(v) && HAS_ALPHA.test(v)
}

export function shouldMask(
  value: string | null | undefined,
  strength: Strength,
  placeholder: string,
  revealPlaceholders = true,
): boolean {
  if (value === null || value === undefined) return false
  const v = value.trim()
  if (!v) return false
  if (placeholder && v.includes(placeholder)) return false
  if (LITERALS.has(v.toLowerCase()) || v === '0' || v === '1') return false
  if (v.length <= 3 && !HAS_ALNUM.test(v)) return false // "'", "$", "-" ...
  if (isReference(v)) return false
  if (revealPlaceholders && isDummy(v)) return false
  if (PATHLIKE.test(v)) return false
  if (FORMAT_ONLY.test(v)) return false
  if (strength === 'weak') return looksSecret(v)
  return true
}
