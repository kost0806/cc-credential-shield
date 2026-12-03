// Format-aware credential masking.
//
// new Masker(config).mask(text, profile) returns { text, findings } where every
// detected secret value is replaced by the placeholder (***MASKED*** by
// default). Masking never adds or removes lines, so line numbers in the masked
// text match the original; a multi-line secret becomes one placeholder per line.

import type { ShieldConfig } from './config'
import { defaultConfig } from './config'
import { CONFIG_PROFILES, type Profile } from './filetypes'
import { KeyClassifier, segments, shouldMask, stripChars, tailStrength, type Strength } from './keys'
import { COMPILED_TOKEN_PATTERNS, type TokenPattern } from './patterns'
import { ci, end, fromPythonRegex, group, LineIndex, matches, replaceGroup, start, sub, type Match } from './regex'

export type Finding = { readonly kind: string; readonly line: number; readonly key?: string }
export type MaskResult = { readonly text: string; readonly findings: readonly Finding[] }

// --- regexes ---------------------------------------------------------------------

const SHELL_WORDS = '(?:export|set|setx|declare|typeset|readonly|local|ENV|ARG|SetEnv|setenv|env)'

// A config line: [diff marker][indent][comment marker][- ][export ]KEY <sep> rest
const KV_LINE = new RegExp(
  '^(?<lead>' +
    String.raw`(?:[+\-](?=[ \t]*[#;!/"'A-Za-z0-9_@$-]))?[ \t]*` +
    String.raw`(?<comment>(?:#+|;+|\/\/+(?=[ \t])|!|--(?=[ \t])|REM\b)[ \t]*)?` +
    String.raw`(?:-[ \t]+)?` +
    String.raw`(?:` + SHELL_WORDS + String.raw`[ \t]+(?:-{1,2}[A-Za-z]+[ \t]+)*)?` +
    ')' +
    String.raw`(?<key>"[^"\n]{1,256}"|'[^'\n]{1,256}'|(?:\/\/[^\s=]*?:)?[A-Za-z0-9_@$][\w.\-@$\[\]/]{0,255}?)` +
    String.raw`(?<sep>[ \t]*(?:=(?![=>~])|:(?![/\\:=]))[ \t]*|[ \t]+(?=[^\s=:#;!]))` +
    String.raw`(?<rest>.*)$`,
  'd',
)

const YAML_BLOCK_INDICATOR = /^[|>][0-9+-]*$/
const YAML_TAG_ANCHOR = /^(?:(?:![\w!/:.-]*|&[\w-]+)[ \t]+)+/
const INLINE_COMMENT_HASH = /[ \t]+#/
const INLINE_COMMENT_SEMI = /[ \t]+[#;]/
const INDENT = /^[ \t]*/
const K8S_SECRET_KIND = /^kind:[ \t]*["']?Secret["']?[ \t]*(?:#.*)?$/m
const YAML_DOC_SPLIT = /^---/gm
const LIST_ITEM = /^([ \t]*-[ \t]+)(.+?)[ \t]*$/

// PEM private keys
const PEM_BEGIN = /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----/d
const PEM_END = /-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----/d
const BASE64_LINE = /^[ \t]*[A-Za-z0-9+/=]{16,}[ \t]*\r?$/

// XML
const XML_PAIR = new RegExp(
  `<(?<nt>${ci('name')}|${ci('key')})>[ \\t\\r\\n]*(?<k>[^<>]{1,256}?)[ \\t\\r\\n]*</\\k<nt>>` +
    String.raw`(?<mid>(?:\s|<!--.*?-->)*)` +
    `<(?<vt>${ci('value')}|${ci('string')}|${ci('data')}|${ci('integer')}|${ci('real')})(?:\\s[^<>]*)?>(?<v>[^<]*)</\\k<vt>>`,
  'gds',
)
const XML_ELEMENT = new RegExp(
  String.raw`<(?<tag>[A-Za-z_][\w.\-]*(?::[A-Za-z_][\w.\-]*)?)(?<attrs>(?:\s[^<>]*?)?)(?<!\/)>` +
    String.raw`(?<body>[^<]*|\s*<!\[CDATA\[.*?\]\]>\s*)<\/\k<tag>\s*>`,
  'gds',
)
const XML_TAG = /<[A-Za-z_][\w:.-]*(?:\s[^<>]*?)?\/?>/gds
const XML_ATTR = /(?<name>[A-Za-z_][\w:.-]*)(?<eq>\s*=\s*)(?<q>["'])(?<val>[^"'<>]*)\k<q>/gd
const CDATA = /^(\s*<!\[CDATA\[)(.*?)(\]\]>\s*)$/s
const NAME_ATTRS = new Set(['name', 'key', 'id', 'property', 'param', 'variable', 'setting', 'field', 'alias', 'for'])
const VALUE_ATTRS = new Set(['value', 'val', 'content', 'default', 'defaultvalue', 'data', 'text', 'secret'])

// Quoted literals: key = "value", "key": "value", key("value"), "key", "value"
const QUOTED_KV = new RegExp(
  String.raw`(?<key>"(?<kd>[^"\\\n]{1,128})"|'(?<ks>[^'\\\n]{1,128})'|(?<![\w$@.\-])(?<kb>[$@]{0,2}[A-Za-z_][\w.\-]{0,127}))` +
    String.raw`(?<sep>[ \t]*\]?[ \t]*(?:=(?!=)|:=|=>|:|->)[ \t]*|[ \t]*,[ \t]*)` +
    String.raw`(?<q>["'` + '`' + String.raw`])(?<val>(?:\\.|(?!\k<q>)[^\\\n]){0,4096})\k<q>`,
  'gd',
)
// setPassword("x") / withToken('x'): a one-argument setter call
const SETTER_CALL = new RegExp(
  String.raw`(?<![\w$@])(?<kb>[A-Za-z_][\w.]{0,127})\([ \t]*(?<q>["'` + '`' +
    String.raw`])(?<val>(?:\\.|(?!\k<q>)[^\\\n]){0,4096})\k<q>[ \t]*\)`,
  'gd',
)
const QUOTED_KEY_NUMBER = /(?<key>"(?<kd>[^"\\\n]{1,128})")(?<sep>[ \t]*:[ \t]*)(?<val>-?\d[\d.eE+-]*)(?=[ \t]*[,}\r\n])/gd
const JSON_NAME_VALUE = new RegExp(
  String.raw`(?<pre>["'](?:name|key|Name|Key|variable|ParameterKey|ParameterName)["'][ \t]*:[ \t]*["'](?<k>[^"'\n]{1,128})["'][ \t]*,\s*["'](?:value|Value|ParameterValue)["'][ \t]*:[ \t]*)` +
    String.raw`(?<q>["'])(?<val>(?:\\.|(?!\k<q>)[^\\\n]){0,4096})\k<q>`,
  'gd',
)
const K8S_JSON_DATA = /"(?:data|stringData)"[ \t]*:[ \t]*\{(?<body>[^{}]*)\}/gd
const JSON_STRING_VALUE = /(?<pre>"[^"\\\n]*"[ \t]*:[ \t]*)"(?<val>(?:\\.|[^"\\\n])*)"/gd
const K8S_JSON_KIND = /"kind"[ \t]*:[ \t]*"Secret"/

// Loose (source code / command output) rules
const LOOSE_ENV_LINE =
  /^(?<lead>(?:[+-](?=[ \t]*[A-Za-z_]))?[ \t]*(?:(?:export|set|ENV|ARG|declare|readonly|local)[ \t]+)?)(?<key>[A-Za-z_][\w.-]*)=(?<val>[^\s"'`$({[][^\s()]*?)[ \t]*\r?$/d
const LOOSE_INLINE_ENV = /(?<![\w$./-])(?<key>[A-Z][A-Z0-9_]*[A-Z0-9])=(?<val>[^\s"'`;|&)<>$]+)/gd
const LOOSE_YAML =
  /^(?<lead>(?:[+-](?=[ \t]*[A-Za-z_]))?[ \t]*(?:-[ \t]+)?)(?<key>[A-Za-z_][\w.-]*)[ \t]*:[ \t]+(?<val>[^\s#'"`{[(<&*!|>][^#\n]*?)[ \t]*\r?$/d
const TYPE_WORDS = new Set([
  'str', 'string', 'int', 'integer', 'number', 'bool', 'boolean', 'float', 'double', 'any',
  'none', 'null', 'optional', 'unknown', 'object', 'bytes', 'char', 'void', 'text', 'uuid',
  'secretstr', 'secretbytes', 'date', 'datetime', 'long', 'short', 'byte', 'record', 'map',
  'list', 'array', 'dict', 'tuple', 'set', 'interface', 'type', 'struct', 'self', 'true',
  'false', 'required', 'varchar', 'nvarchar', 'blob',
])
const CAMEL_WORDS = /^(?:[A-Z][a-z]+){2,}(?:\[[^\]]*\])?$/
const GENERIC_TYPE = /^[A-Za-z_]\w*\[.*\]$/
const CLI_FLAG =
  /(?<![\w-])--?(?<key>[A-Za-z][\w-]*[A-Za-z0-9])(?<sep>=|[ \t]+)(?<val>"[^"\n]*"|'[^'\n]*'|[^\s"'\-<[{(&.`][^\s"';|&`]*)/gd
const UPPER_WORD = /^[A-Z][A-Z_]*$/

// Inline rules (every profile)
const CONN_STR =
  /(?:[A-Za-z][A-Za-z0-9 _-]{0,40}[ \t]*=[^;\r\n"'<>]{0,256};[ \t]*)+[A-Za-z][A-Za-z0-9 _-]{0,40}[ \t]*=[^;\r\n"'<>]{0,256};?/gd
const CONN_PAIR = /(?<k>[A-Za-z][A-Za-z0-9 _-]{0,40}?)(?<sep>[ \t]*=[ \t]*)(?<v>[^;\r\n"'<>]{0,256})/gd
const LIBPQ_HINT = /(?<![\w.-])(?:host|hostaddr|dbname|user|port|sslmode)=[^\s,)]/
const LIBPQ_PASSWORD = /(?<![\w.-])(?<k>password|passwd|pwd|sslpassword)=(?<v>'(?:[^'\\\n]|\\.)*'|[^\s'";)(,]+)/gd
const LIBPQ_LINE = /^.*(?:password|passwd|pwd)=.*$/gmd
const CALL_BEFORE = /(?<fn>\w+)[ \t]*\([ \t]*$/
// Calls whose ("NAME", "value") arguments are a name and its value / default value.
const PAIR_CALLS = new Set([
  'define', 'set', 'put', 'setenv', 'putenv', 'setdefault', 'setproperty', 'setitem', 'setvalue',
  'setsecret', 'getenv', 'get', 'getproperty', 'getstring', 'getsecret', 'env', 'add', 'store',
  'save', 'update', 'option', 'config', 'secret', 'credential', 'credentials',
])
const SETTER_PREFIXES = new Set(['set', 'put', 'with', 'use', 'store', 'save', 'add', 'update', 'login', 'authenticate', 'define'])
const URL_CREDS = /(?<pre>\b[A-Za-z][A-Za-z0-9+.-]{1,30}:\/\/[^\s:/?#@'"<>]*:)(?<v>[^\s/?#@'"<>]+)(?=@)/gd
const URL_TEMPLATE_VALUE = /^\{[\w.]*\}$|^%s$/
const URL_QUERY = /(?<pre>[?&](?<k>[A-Za-z0-9_.\-[\]]{1,64})=)(?<v>[^&#\s"'<>]+)/gd
// "Authorization: <scheme> <value>" as an HTTP header (colon) or a quoted string value.
const AUTH_SCHEME =
  '(?:(?:' +
  ['bearer', 'basic', 'token', 'digest', 'apikey', 'key', 'sharedaccesssignature', 'sso-key', 'bot'].map(ci).join('|') +
  ')[ \\t]+)?'
const AUTH_HEADER = new RegExp(
  `(?<pre>\\b(?:${ci('proxy-')})?${ci('authorization')}(?:["']?[ \\t]*:[ \\t]*["']?|["']?[ \\t]*[:=][ \\t]*["'])[ \\t]*` +
    AUTH_SCHEME +
    String.raw`)(?<v>[A-Za-z0-9._~+/=\-:]{8,})(?![\w(\[])`,
  'gd',
)
const API_KEY_HEADER = new RegExp(
  '(?<pre>\\b(?:' +
    [
      'x-api-key', 'api-key', 'apikey', 'x-auth-token', 'x-access-token', 'private-token',
      'x-vault-token', 'x-goog-api-key', 'ocp-apim-subscription-key', 'x-functions-key',
    ].map(ci).join('|') +
    String.raw`)["']?[ \t]*:[ \t]*["']?)(?<v>[^\s"'\r\n\\]{8,})`,
  'gd',
)
const COOKIE_HEADER = new RegExp(String.raw`\b(?:` + ci('set-') + ')?' + ci('cookie') + String.raw`[ \t]*:[ \t]*(?<body>[^\r\n"']*)`, 'gd')
const COOKIE_PAIR = /(?<pre>(?:^|;)[ \t]*(?<k>[^=;\s]+)=)(?<v>[^;\s\\]+)/gd
const BEARER = /(?<pre>\b[Bb]earer[ \t]+)(?<v>[A-Za-z0-9._~+/-]{16,}=*)/gd
const BASIC = /(?<pre>\b[Bb]asic[ \t]+)(?<v>[A-Za-z0-9+/]{12,}={0,2})(?![\w+/=])/gd
const BASIC_SHAPE = /[0-9+/=]|[a-z].*[A-Z]|[A-Z].*[a-z]/
const CURL_USER = /(?<pre>(?<![\w-])(?:-u|--user|--proxy-user)[ \t]+["']?[^\s:"']+:)(?<v>[^\s"']+)/gd
const NETRC = /(?<pre>(?<![\w-])(?:password|passwd|account)[ \t]+)(?<v>\S+)/gd

// --- helpers -----------------------------------------------------------------------

function indentOf(s: string): string {
  return INDENT.exec(s)![0]
}

function stripCr(line: string): [string, string] {
  return line.endsWith('\r') ? [line.slice(0, -1), '\r'] : [line, '']
}

function inRanges(i: number, ranges: readonly (readonly [number, number])[]): boolean {
  return ranges.some(([a, b]) => a <= i && i <= b)
}

function findClosingQuote(s: string, from: number, quote: string): number | null {
  let i = from
  while (i < s.length) {
    const c = s[i]
    if (c === '\\' && quote !== "'") {
      i += 2
      continue
    }
    if (c === quote) return i
    i++
  }
  return null
}

function endsWithContinuation(line: string): boolean {
  const stripped = line.trimEnd()
  let n = 0
  for (let i = stripped.length - 1; i >= 0 && stripped[i] === '\\'; i--) n++
  return n % 2 === 1
}

function valueText(rest: string): string {
  const i = rest.indexOf(' #')
  return i === -1 ? rest : rest.slice(0, i)
}

/**
 * Locate the value inside the text following the separator:
 * [start, end, quote, opened] where `opened` means the value starts with a
 * quote that is not closed on this line.
 */
function valueSpan(rest: string, profile: Profile): [number, number, string | null, boolean] {
  if (!rest) return [0, 0, null, false]
  const q = rest[0]!
  if (q === '"' || q === "'" || q === '`') {
    const close = findClosingQuote(rest, 1, q)
    if (close === null) return [1, rest.length, q, true]
    return [1, close, q, false]
  }
  let stop = rest.length
  if (profile !== 'properties') {
    const comment = (profile === 'conf' ? INLINE_COMMENT_SEMI : INLINE_COMMENT_HASH).exec(rest)
    if (comment) stop = comment.index
  }
  let value = rest.slice(0, stop).trimEnd()
  if (profile !== 'properties' && profile !== 'env' && (value.endsWith(',') || value.endsWith(';')) && value.length > 1) {
    value = value.slice(0, -1).trimEnd()
  }
  if ((profile === 'properties' || profile === 'env' || profile === 'conf') && endsWithContinuation(value)) {
    value = value.slice(0, -1)
  }
  return [0, value.length, null, false]
}

function splitUnescaped(s: string, sep: string): string[] {
  const parts: string[] = []
  let cur = ''
  let i = 0
  while (i < s.length) {
    const c = s[i]!
    if (c === '\\' && i + 1 < s.length) {
      cur += s.slice(i, i + 2)
      i += 2
      continue
    }
    if (c === sep) {
      parts.push(cur)
      cur = ''
    } else cur += c
    i++
  }
  parts.push(cur)
  return parts
}

function unescapePreview(val: string): string {
  return val.replace(/\\"/g, '"').replace(/\\'/g, "'")
}

/** "password": "Password" in translation files is a label, not a secret. */
function sameWords(key: string, val: string): boolean {
  const k = key.toLowerCase().replace(/[^a-z0-9]/g, '')
  const v = val.toLowerCase().replace(/[^a-z0-9]/g, '')
  return v !== '' && v === k
}

function lineOfLazy(text: string): (pos: number) => number {
  let idx: LineIndex | null = null
  return pos => (idx ??= new LineIndex(text)).line(pos)
}

function compileCustom(patterns: ShieldConfig['extraPatterns']): TokenPattern[] {
  const out: TokenPattern[] = []
  for (const p of patterns) {
    try {
      out.push({ kind: p.name, regex: new RegExp(fromPythonRegex(p.regex), 'gmd') })
    } catch {
      // an invalid custom pattern is skipped (config loading reports it)
    }
  }
  return out
}

// --- the masker ----------------------------------------------------------------------

export class Masker {
  readonly cfg: ShieldConfig
  readonly ph: string
  readonly keys: KeyClassifier
  private readonly custom: TokenPattern[]

  constructor(config?: ShieldConfig) {
    this.cfg = config ?? defaultConfig()
    this.ph = this.cfg.placeholder
    this.keys = new KeyClassifier(this.cfg.extraSensitiveKeys, this.cfg.ignoreKeys)
    this.custom = compileCustom(this.cfg.extraPatterns)
  }

  mask(text: string, profile: Profile = 'text'): MaskResult {
    if (!text) return { text, findings: [] }
    const findings: Finding[] = []
    text = this.passPem(text, findings)
    if (CONFIG_PROFILES.has(profile)) text = this.passKvLines(text, profile, findings)
    else if (profile === 'netrc') text = this.subValue(NETRC, text, findings, 'netrc-password')
    else if (profile === 'pgpass') text = this.passPgpass(text, findings)
    else if (profile === 'htpasswd') text = this.passHtpasswd(text, findings)
    if (profile === 'xml' || profile === 'auto' || profile === 'text') text = this.passXml(text, findings)
    text = this.passQuoted(text, profile, findings)
    if (profile === 'text') text = this.passLoose(text, findings)
    text = this.passInline(text, findings)
    findings.sort((a, b) => a.line - b.line)
    return { text, findings }
  }

  /** Placeholder for `value`, keeping its line structure. */
  maskValue(value: string): string {
    if (!value.includes('\n')) return this.ph
    return value
      .split('\n')
      .map(line => {
        const [core, cr] = stripCr(line)
        return core.trim() ? indentOf(core) + this.ph + cr : line
      })
      .join('\n')
  }

  private want(key: string, value: string, strength?: Strength): boolean {
    const st = strength === undefined ? this.keys.classify(key) : strength
    if (!st) return false
    return shouldMask(value, st, this.ph, this.cfg.revealPlaceholders)
  }

  private strongValue(value: string): boolean {
    return shouldMask(value, 'strong', this.ph, this.cfg.revealPlaceholders)
  }

  /** Replace group `v` of every match (when `decide(match)` agrees). */
  private subValue(re: RegExp, text: string, findings: Finding[], kind: string, decide?: (m: Match) => boolean): string {
    const lineOf = lineOfLazy(text)
    return sub(re, text, m => {
      const v = group(m, 'v')
      if (!v || v.includes(this.ph)) return m[0]
      if (decide && !decide(m)) return m[0]
      findings.push({ kind, line: lineOf(start(m, 'v')), key: group(m, 'k') })
      return replaceGroup(m, 'v', this.maskValue(v))
    })
  }

  // -- PEM blocks ---------------------------------------------------------------------
  private passPem(text: string, findings: Finding[]): string {
    if (!text.includes('PRIVATE KEY')) return text
    const lines = text.split('\n')
    let inside = false
    let changed = false
    let firstEnd: number | null = null
    let seenBegin = false
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i]!
      const b = PEM_BEGIN.exec(line)
      const e = PEM_END.exec(line)
      if (b) seenBegin = true
      if (!seenBegin && e && firstEnd === null) firstEnd = i
      const bEnd = b ? b.index + b[0].length : -1
      if (b && e && e.index > bEnd) {
        if (line.slice(bEnd, e.index).trim()) {
          lines[i] = line.slice(0, bEnd) + this.ph + line.slice(e.index)
          findings.push({ kind: 'private-key', line: i + 1 })
          changed = true
        }
        inside = false
        continue
      }
      if (b) {
        const rest = line.slice(bEnd).trim()
        if (rest && !['"', "'", '\\n"', '\\n', '",', "',"].includes(rest)) lines[i] = line.slice(0, bEnd) + this.ph
        inside = true
        findings.push({ kind: 'private-key', line: i + 1 })
        changed = true
        continue
      }
      if (e && inside) {
        const before = line.slice(0, e.index)
        if (before.trim() && before.trim() !== '\\n') lines[i] = indentOf(before) + this.ph + line.slice(e.index)
        inside = false
        continue
      }
      if (inside) {
        const [core, cr] = stripCr(line)
        if (core.trim()) lines[i] = indentOf(core) + this.ph + cr
      }
    }
    // Body without BEGIN (e.g. a Read that starts in the middle of a key).
    if (firstEnd !== null) {
      let j = firstEnd - 1
      let maskedAny = false
      while (j >= 0 && BASE64_LINE.test(lines[j]!)) {
        const [core, cr] = stripCr(lines[j]!)
        lines[j] = indentOf(core) + this.ph + cr
        maskedAny = true
        j--
      }
      if (maskedAny) {
        findings.push({ kind: 'private-key', line: firstEnd + 1 })
        changed = true
      }
    }
    return changed ? lines.join('\n') : text
  }

  // -- line based KEY=VALUE formats ------------------------------------------------------
  private passKvLines(text: string, profile: Profile, findings: Finding[]): string {
    const lines = text.split('\n')
    const allowWsSep = profile === 'properties' || profile === 'conf'
    const yamlish = profile === 'yaml' || profile === 'auto'
    const k8sRanges = yamlish ? k8sSecretRanges(text) : []
    let blockIndent: number | null = null // masking a YAML block scalar deeper than this
    let sectionIndent: number | null = null // every value deeper than this is sensitive
    let openQuote: string | null = null // inside a multi-line quoted value
    let continuation = false // previous line ended with a backslash
    let pending: [number, number] | null = null // [column, remaining] after "name: SOME_SECRET"
    let changed = false

    for (let i = 0; i < lines.length; i++) {
      const [core, cr] = stripCr(lines[i]!)

      if (openQuote !== null) {
        const close = findClosingQuote(core, 0, openQuote)
        if (close === null) {
          if (core.trim()) {
            lines[i] = indentOf(core) + this.ph + cr
            changed = true
          }
          continue
        }
        if (core.slice(0, close).trim()) {
          lines[i] = indentOf(core) + this.ph + core.slice(close) + cr
          changed = true
        }
        openQuote = null
        continue
      }

      if (continuation) {
        if (core.trim()) {
          lines[i] = indentOf(core) + this.ph + cr
          changed = true
        }
        continuation = endsWithContinuation(core)
        continue
      }

      const indentLen = indentOf(core).length
      const stripped = core.trim()

      if (blockIndent !== null) {
        if (!stripped) continue
        if (indentLen > blockIndent) {
          lines[i] = core.slice(0, indentLen) + this.ph + cr
          changed = true
          continue
        }
        blockIndent = null
      }

      if (sectionIndent !== null && stripped && indentLen <= sectionIndent) sectionIndent = null

      if (!stripped || core.length > 8192) continue

      const m = KV_LINE.exec(core) as Match | null
      if (m === null || (!allowWsSep && !group(m, 'sep')!.trim())) {
        // Bare list items / scalars inside a sensitive YAML section.
        if (sectionIndent !== null && indentLen > sectionIndent) {
          const item = LIST_ITEM.exec(core)
          if (item && item[2] !== '|' && item[2] !== '>' && !item[2]!.includes(this.ph)) {
            lines[i] = item[1] + this.ph + cr
            findings.push({ kind: 'sensitive-section', line: i + 1 })
            changed = true
          }
        }
        continue
      }

      const key = group(m, 'key')!
      const keyCol = start(m, 'key')
      const sep = group(m, 'sep')!
      const rest = group(m, 'rest')!
      const commented = group(m, 'comment') !== undefined
      if (commented && !sep.trim()) continue

      const bareKey = stripChars(key, '"\'')
      let strength = this.keys.classify(key)
      if (sectionIndent !== null && keyCol > sectionIndent) strength = 'strong'
      if (pending !== null) {
        const col: number = pending[0]
        const remaining: number = pending[1]
        if (keyCol === col && ['value', 'val', 'secret'].includes(bareKey.toLowerCase())) {
          strength = 'strong'
          pending = null
        } else pending = remaining > 1 ? [col, remaining - 1] : null
      }
      if (k8sRanges.length && (bareKey === 'data' || bareKey === 'stringData') && inRanges(i, k8sRanges)) {
        if (!valueText(rest).trim() && sectionIndent === null) sectionIndent = keyCol
        continue
      }

      // "name: DB_PASSWORD" followed by "value: ..." (k8s env, compose, CI files)
      if (['name', 'key', 'variable', 'id'].includes(bareKey.toLowerCase())) {
        const val = stripChars(valueText(rest).trim(), '"\',')
        if (val && !val.includes(' ') && this.keys.classify(val)) {
          pending = [keyCol, 3]
          continue
        }
      }
      if (!strength) continue

      const [vstart, vend, quote, opened] = valueSpan(rest, profile)
      const value = rest.slice(vstart, vend)
      const base = start(m, 'rest')

      if (!value.trim() && !opened) {
        const after = rest.slice(vend).trim()
        if (yamlish && sep.trim() === ':' && sectionIndent === null && !commented && (!after || after.startsWith('#'))) {
          sectionIndent = keyCol // "secrets:" followed by an indented block
        }
        continue
      }
      if (commented && (opened || value.trim().includes(' '))) continue // prose in a comment

      if (quote === null && yamlish) {
        const tag = YAML_TAG_ANCHOR.exec(value)
        const tagged = tag ? value.slice(tag[0].length) : value
        if (YAML_BLOCK_INDICATOR.test(tagged.trim())) {
          blockIndent = keyCol
          findings.push({ kind: 'key-value', line: i + 1, key: bareKey })
          continue
        }
      }

      if (opened) {
        if (shouldMask(value || 'x', strength, this.ph, this.cfg.revealPlaceholders)) {
          lines[i] = core.slice(0, base + vstart) + this.ph + cr
          findings.push({ kind: 'key-value', line: i + 1, key: bareKey })
          changed = true
          openQuote = quote
        }
        continue
      }

      if (!shouldMask(value, strength, this.ph, this.cfg.revealPlaceholders)) continue
      lines[i] = core.slice(0, base + vstart) + this.ph + core.slice(base + vend) + cr
      findings.push({ kind: 'key-value', line: i + 1, key: bareKey })
      changed = true
      if (quote === null && (profile === 'properties' || profile === 'env' || profile === 'conf') && endsWithContinuation(core)) {
        continuation = true
      }
    }
    return changed ? lines.join('\n') : text
  }

  // -- special files --------------------------------------------------------------------
  private passPgpass(text: string, findings: Finding[]): string {
    const lines = text.split('\n')
    let changed = false
    lines.forEach((line, i) => {
      if (!line.trim() || line.trimStart().startsWith('#')) return
      const [core, cr] = stripCr(line)
      const parts = splitUnescaped(core, ':')
      if (parts.length >= 5 && parts[parts.length - 1]!.trim()) {
        lines[i] = parts.slice(0, -1).join(':') + ':' + this.ph + cr
        findings.push({ kind: 'pgpass-password', line: i + 1 })
        changed = true
      }
    })
    return changed ? lines.join('\n') : text
  }

  private passHtpasswd(text: string, findings: Finding[]): string {
    const lines = text.split('\n')
    let changed = false
    lines.forEach((line, i) => {
      if (!line.includes(':') || line.trimStart().startsWith('#')) return
      const colon = line.indexOf(':')
      const user = line.slice(0, colon)
      const [pw, cr] = stripCr(line.slice(colon + 1))
      if (pw.trim()) {
        lines[i] = user + ':' + this.ph + cr
        findings.push({ kind: 'htpasswd-hash', line: i + 1, key: user })
        changed = true
      }
    })
    return changed ? lines.join('\n') : text
  }

  // -- XML ------------------------------------------------------------------------------
  private maskPadded(value: string): string {
    const stripped = value.trim()
    if (!stripped) return value
    const at = value.indexOf(stripped)
    return value.slice(0, at) + this.maskValue(stripped) + value.slice(at + stripped.length)
  }

  private passXml(text: string, findings: Finding[]): string {
    if (!text.includes('<')) return text

    // <name>db.password</name><value>secret</value>  /  plist <key>..</key><string>..</string>
    let lineOf = lineOfLazy(text)
    text = sub(XML_PAIR, text, m => {
      const v = group(m, 'v')!
      const k = group(m, 'k')!
      if (!this.want(k, v)) return m[0]
      findings.push({ kind: 'xml-pair', line: lineOf(start(m, 'v')), key: k.trim() })
      return replaceGroup(m, 'v', this.maskPadded(v))
    })

    // <password>secret</password> ; <entry key="db.password">secret</entry>
    lineOf = lineOfLazy(text)
    text = sub(XML_ELEMENT, text, m => {
      const body = group(m, 'body')!
      const local = group(m, 'tag')!.split(':').pop()!
      let strength = this.keys.classify(local)
      let key = local
      if (!strength) {
        for (const am of matches(XML_ATTR, group(m, 'attrs') ?? '')) {
          if (NAME_ATTRS.has(group(am, 'name')!.split(':').pop()!.toLowerCase())) {
            const st = this.keys.classify(group(am, 'val')!)
            if (st) {
              strength = st
              key = group(am, 'val')!
              break
            }
          }
        }
      }
      if (!strength) return m[0]
      const cd = CDATA.exec(body)
      const inner = cd ? cd[2]! : body
      if (!shouldMask(inner, strength, this.ph, this.cfg.revealPlaceholders)) return m[0]
      findings.push({ kind: 'xml-element', line: lineOf(start(m, 'body')), key })
      const newBody = cd ? cd[1] + this.maskPadded(inner) + cd[3] : this.maskPadded(body)
      return replaceGroup(m, 'body', newBody)
    })

    // password="secret" ; <add key="ApiKey" value="secret"/>
    lineOf = lineOfLazy(text)
    return sub(XML_TAG, text, m => {
      const tagText = m[0]
      const attrs = [...matches(XML_ATTR, tagText)]
      if (attrs.length === 0) return tagText
      let named: [Strength, string] | null = null
      for (const am of attrs) {
        if (NAME_ATTRS.has(group(am, 'name')!.split(':').pop()!.toLowerCase())) {
          const st = this.keys.classify(group(am, 'val')!)
          if (st) {
            named = [st, group(am, 'val')!]
            break
          }
        }
      }
      let out = ''
      let last = 0
      let hit = false
      for (const am of attrs) {
        const aname = group(am, 'name')!.split(':').pop()!
        const val = group(am, 'val')!
        let strength: Strength = null
        let key = aname
        if (named && VALUE_ATTRS.has(aname.toLowerCase())) [strength, key] = named
        else if (!NAME_ATTRS.has(aname.toLowerCase())) strength = this.keys.classify(aname)
        if (strength && shouldMask(val, strength, this.ph, this.cfg.revealPlaceholders)) {
          out += tagText.slice(last, start(am, 'val')) + this.maskValue(val)
          last = end(am, 'val')
          hit = true
          findings.push({ kind: 'xml-attribute', line: lineOf(m.index + start(am, 'val')), key })
        }
      }
      return hit ? out + tagText.slice(last) : tagText
    })
  }

  // -- quoted literals (JSON, code, YAML with quotes) ---------------------------------------
  private passQuoted(text: string, profile: Profile, findings: Finding[]): string {
    if (!text.includes('"') && !text.includes("'") && !text.includes('`')) return text
    const structured = profile === 'json' || profile === 'yaml' || profile === 'auto'

    let source = text
    let lineOf = lineOfLazy(source)
    text = sub(QUOTED_KV, source, m => {
      const key = group(m, 'kd') ?? group(m, 'ks') ?? group(m, 'kb')!
      const sep = group(m, 'sep')!
      const name = key.replace(/^[$@]+/, '')
      let strength: Strength | undefined
      if (name.includes(' ') && !structured) return m[0] // cond ? 'Read only token' : 'x' in code
      if (sep.includes(',')) {
        // define('DB_PASSWORD', 'x') / put("password", "x"): a quoted, identifier-like
        // name whose last word is a credential word. Not ["a", "b"] lists.
        if (group(m, 'kb') !== undefined || profile === 'json') return m[0]
        if (!/^[\w.-]+$/.test(name)) return m[0]
        // only as arguments of define()/set()/put()/getenv()/get() ..., not tuples or log calls
        const call = CALL_BEFORE.exec(source.slice(Math.max(0, m.index - 120), m.index))
        if (!call || !PAIR_CALLS.has(call.groups!['fn']!.toLowerCase())) return m[0]
        strength = tailStrength(name)
        if (!strength) return m[0]
      }
      const val = group(m, 'val')!
      if (!this.want(name, unescapePreview(val), strength)) return m[0]
      if (sameWords(key, val)) return m[0]
      findings.push({ kind: 'key-value', line: lineOf(start(m, 'val')), key })
      return replaceGroup(m, 'val', this.ph)
    })

    if (text.includes('(')) {
      source = text
      lineOf = lineOfLazy(source)
      text = sub(SETTER_CALL, source, m => {
        // setPassword("x") / withToken("x"), not token.endswith("x") or get_password("svc")
        const name = group(m, 'kb')!.split('.').pop()!
        const segs = segments(name)
        if (segs.length < 2 || !SETTER_PREFIXES.has(segs[0]!)) return m[0]
        const strength = tailStrength(name)
        if (!strength || !this.want(name, unescapePreview(group(m, 'val')!), strength)) return m[0]
        findings.push({ kind: 'key-value', line: lineOf(start(m, 'val')), key: name })
        return replaceGroup(m, 'val', this.ph)
      })
    }

    if (profile === 'json' || profile === 'auto' || profile === 'text' || profile === 'yaml') {
      lineOf = lineOfLazy(text)
      text = sub(QUOTED_KEY_NUMBER, text, m => {
        const key = group(m, 'kd')!
        if (this.keys.classify(key) !== 'strong') return m[0]
        findings.push({ kind: 'key-value', line: lineOf(start(m, 'val')), key })
        return replaceGroup(m, 'val', this.ph)
      })
    }

    lineOf = lineOfLazy(text)
    text = sub(JSON_NAME_VALUE, text, m => {
      const k = group(m, 'k')!
      if (!this.keys.classify(k)) return m[0]
      const val = group(m, 'val')!
      if (!val.trim() || val.includes(this.ph)) return m[0]
      findings.push({ kind: 'name-value', line: lineOf(start(m, 'val')), key: k })
      return replaceGroup(m, 'val', this.ph)
    })

    if (text.includes('"kind"') && K8S_JSON_KIND.test(text)) {
      lineOf = lineOfLazy(text)
      text = sub(K8S_JSON_DATA, text, m => {
        const bodyStart = start(m, 'body')
        const body = sub(JSON_STRING_VALUE, group(m, 'body')!, mm => {
          const val = group(mm, 'val')
          if (!val || val.includes(this.ph)) return mm[0]
          findings.push({ kind: 'k8s-secret', line: lineOf(bodyStart + start(mm, 'val')) })
          return group(mm, 'pre') + '"' + this.ph + '"'
        })
        return replaceGroup(m, 'body', body)
      })
    }
    return text
  }

  // -- loose rules for code / command output -------------------------------------------------
  private looseYamlValueOk(val: string): boolean {
    const v = val.trim()
    if (!v || ',;{(['.includes(v[v.length - 1]!) || /[()<>{} \t]/.test(v)) return false
    if (TYPE_WORDS.has(v.toLowerCase().replace(/\?+$/, '')) || CAMEL_WORDS.test(v)) return false
    if (GENERIC_TYPE.test(v)) return false // Optional[str], List[int]
    return true
  }

  private passLoose(text: string, findings: Finding[]): string {
    const lines = text.split('\n')
    let changed = false
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i]!
      if (!line || line.length > 8192) continue
      let next = line
      const env = LOOSE_ENV_LINE.exec(next) as Match | null
      if (env && this.want(group(env, 'key')!, group(env, 'val')!)) {
        next = next.slice(0, start(env, 'val')) + this.ph + next.slice(end(env, 'val'))
        findings.push({ kind: 'key-value', line: i + 1, key: group(env, 'key') })
      } else {
        const y = LOOSE_YAML.exec(next) as Match | null
        if (y && this.looseYamlValueOk(group(y, 'val')!) && this.want(group(y, 'key')!, group(y, 'val')!)) {
          next = next.slice(0, start(y, 'val')) + this.ph + next.slice(end(y, 'val'))
          findings.push({ kind: 'key-value', line: i + 1, key: group(y, 'key') })
        }
      }
      if (next.includes('=')) {
        next = sub(LOOSE_INLINE_ENV, next, mm => {
          if (!this.want(group(mm, 'key')!, group(mm, 'val')!)) return mm[0]
          findings.push({ kind: 'key-value', line: i + 1, key: group(mm, 'key') })
          return group(mm, 'key') + '=' + this.ph
        })
      }
      if (next.includes('-')) {
        next = sub(CLI_FLAG, next, mm => {
          const key = group(mm, 'key')!
          const strength = this.keys.classify(key)
          if (strength !== 'strong') return mm[0]
          const val = group(mm, 'val')!
          const quoted = (val[0] === '"' || val[0] === "'") && val.length >= 2
          const inner = quoted ? val.slice(1, -1) : val
          if (!shouldMask(inner, strength, this.ph, this.cfg.revealPlaceholders)) return mm[0]
          if (sameWords(key, inner) || UPPER_WORD.test(inner)) return mm[0] // --password PASSWORD in --help output
          findings.push({ kind: 'cli-flag', line: i + 1, key })
          const masked = quoted ? val[0] + this.ph + val[val.length - 1] : this.ph
          return mm[0].slice(0, start(mm, 'val') - mm.index) + masked
        })
      }
      if (next !== line) {
        lines[i] = next
        changed = true
      }
    }
    return changed ? lines.join('\n') : text
  }

  // -- inline rules (all profiles) ----------------------------------------------------------
  private passInline(text: string, findings: Finding[]): string {
    // Connection strings: Server=..;User Id=..;Password=..;
    if (text.includes(';') && text.includes('=')) {
      const lineOf = lineOfLazy(text)
      text = sub(CONN_STR, text, m =>
        sub(CONN_PAIR, m[0], pm => {
          const k = group(pm, 'k')!
          const v = group(pm, 'v')!
          if (!this.want(k.trim(), v)) return pm[0]
          findings.push({ kind: 'connection-string', line: lineOf(m.index + start(pm, 'v')), key: k.trim() })
          const lead = v.length - v.trimStart().length
          const trail = v.length - v.trimEnd().length
          return k + group(pm, 'sep') + v.slice(0, lead) + this.ph + (trail ? v.slice(v.length - trail) : '')
        }),
      )
    }

    if (text.includes('=') && LIBPQ_HINT.test(text)) {
      const lineOf = lineOfLazy(text)
      text = sub(LIBPQ_LINE, text, m => {
        const line = m[0]
        if (!LIBPQ_HINT.test(line)) return line
        return sub(LIBPQ_PASSWORD, line, mm => {
          if (!this.want(group(mm, 'k')!, stripChars(group(mm, 'v')!, "'"))) return mm[0]
          findings.push({ kind: 'connection-string', line: lineOf(m.index), key: group(mm, 'k') })
          return mm[0].slice(0, start(mm, 'v') - mm.index) + this.ph
        })
      })
    }
    if (text.includes('://')) {
      text = this.subValue(URL_CREDS, text, findings, 'url-credentials', m =>
        this.strongValue(group(m, 'v')!) && !URL_TEMPLATE_VALUE.test(group(m, 'v')!))
    }
    if (text.includes('?') || text.includes('&')) {
      text = this.subValue(URL_QUERY, text, findings, 'url-parameter', m => this.want(group(m, 'k')!, group(m, 'v')!))
    }
    const lower = text.toLowerCase()
    if (lower.includes('authorization')) {
      text = this.subValue(AUTH_HEADER, text, findings, 'authorization-header', m => this.strongValue(group(m, 'v')!))
    }
    if (lower.includes('key') || lower.includes('token') || lower.includes('cookie')) {
      text = this.subValue(API_KEY_HEADER, text, findings, 'api-key-header', m => this.strongValue(group(m, 'v')!))
    }
    if (text.includes('ookie')) {
      const lineOf = lineOfLazy(text)
      text = sub(COOKIE_HEADER, text, m => {
        const body = sub(COOKIE_PAIR, group(m, 'body')!, pm => {
          const v = group(pm, 'v')!
          if (v.includes(this.ph) || !(v.length >= 16 && shouldMask(v, 'weak', this.ph, false))) return pm[0]
          findings.push({ kind: 'cookie', line: lineOf(start(m, 'body')), key: group(pm, 'k') })
          return group(pm, 'pre') + this.ph
        })
        return m[0].slice(0, start(m, 'body') - m.index) + body
      })
    }
    if (text.includes('earer')) text = this.subValue(BEARER, text, findings, 'bearer-token')
    if (text.includes('asic')) {
      text = this.subValue(BASIC, text, findings, 'basic-auth', m => BASIC_SHAPE.test(group(m, 'v')!))
    }
    if (text.includes('-u') || text.includes('--user') || text.includes('--proxy-user')) {
      text = this.subValue(CURL_USER, text, findings, 'basic-auth', m => this.strongValue(group(m, 'v')!))
    }

    for (const { kind, regex } of COMPILED_TOKEN_PATTERNS) text = this.subPattern(regex, text, findings, kind)
    for (const { kind, regex } of this.custom) text = this.subPattern(regex, text, findings, kind)
    return text
  }

  private subPattern(re: RegExp, text: string, findings: Finding[], kind: string): string {
    const lineOf = lineOfLazy(text)
    return sub(re, text, m => {
      const name = m.groups?.['secret'] !== undefined ? 'secret' : m.groups?.['s'] !== undefined ? 's' : null
      const val = name ? group(m, name)! : m[0]
      if (!val || val.includes(this.ph)) return m[0]
      findings.push({ kind, line: lineOf(name ? start(m, name) : m.index) })
      return name ? replaceGroup(m, name, this.maskValue(val)) : this.maskValue(val)
    })
  }
}

function k8sSecretRanges(text: string): [number, number][] {
  if (!K8S_SECRET_KIND.test(text)) return []
  const ranges: [number, number][] = []
  const lines = new LineIndex(text)
  const docStarts = [0, ...[...text.matchAll(YAML_DOC_SPLIT)].map(m => m.index), text.length + 1]
  for (let d = 0; d + 1 < docStarts.length; d++) {
    const a = docStarts[d]!
    const b = docStarts[d + 1]!
    if (K8S_SECRET_KIND.test(text.slice(a, b))) ranges.push([lines.line(a) - 1, lines.line(b - 1) - 1])
  }
  return ranges
}

