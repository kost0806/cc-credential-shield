// Configuration.
//
// Settings are merged from (later wins for scalars, lists are concatenated):
//
//   1. built-in defaults
//   2. the mod's options (/config, or settings.json pluginConfigs)
//   3. user config:     ~/.claude/credential-shield.json
//   4. project config:  <project>/.claude/credential-shield.json
//   5. an explicit file named by $CREDENTIAL_SHIELD_CONFIG
//
// A project config comes with the repository, so it may only make masking
// stricter: it cannot switch the shield off, stop prompt masking, or (unless
// the user config sets "trust_project_config") ignore keys or exclude paths.
// CREDENTIAL_SHIELD_DISABLED=1 in the environment turns everything off.

import { isProfile, type Profile, basename } from './filetypes'
import { normKey } from './keys'
import { fromPythonRegex } from './regex'

export const DEFAULT_PLACEHOLDER = '***MASKED***'

export type ExtraPattern = { readonly name: string; readonly regex: string }

export type ShieldConfig = {
  enabled: boolean
  placeholder: string
  /** Extra key words treated as always sensitive (normalized substrings). */
  extraSensitiveKeys: string[]
  /** Key names never masked (normalized, exact). */
  ignoreKeys: string[]
  /** Custom formats; a named group `secret` limits the mask. */
  extraPatterns: ExtraPattern[]
  /** Globs (relative to the project, or absolute) never masked. */
  excludePaths: string[]
  /** [glob, profile] pairs forcing a parser for some files. */
  fileProfiles: [string, Profile][]
  /** Leave obvious dummy values such as "changeme" or "<your-key>" visible. */
  revealPlaceholders: boolean
  /** Put real values back when Claude writes the placeholder into a file. */
  restoreOnWrite: boolean
  /** Mask credentials typed or pasted into the prompt. */
  maskPrompts: boolean
  /** Show a line on the notification bar when something was masked. */
  notify: boolean
  /** Let the project config ignore keys and exclude paths. */
  trustProjectConfig: boolean
  sources: string[]
  warnings: string[]
}

export function defaultConfig(): ShieldConfig {
  return {
    enabled: true,
    placeholder: DEFAULT_PLACEHOLDER,
    extraSensitiveKeys: [],
    ignoreKeys: [],
    extraPatterns: [],
    excludePaths: [],
    fileProfiles: [],
    revealPlaceholders: true,
    restoreOnWrite: true,
    maskPrompts: true,
    notify: true,
    trustProjectConfig: false,
    sources: [],
    warnings: [],
  }
}

export type ConfigLayer = {
  readonly data: unknown
  readonly source: string
  /** false for the project's own config file */
  readonly trusted: boolean
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

function list(v: unknown): unknown[] {
  if (Array.isArray(v)) return v
  if (typeof v === 'string') return v.split(',').map(s => s.trim()).filter(Boolean)
  return []
}

const BOOLEANS: readonly [string, keyof ShieldConfig, boolean][] = [
  // [json key, config field, allowed from the project file]
  ['reveal_placeholders', 'revealPlaceholders', true],
  ['restore_on_write', 'restoreOnWrite', true],
  ['notify', 'notify', true],
  ['mask_prompts', 'maskPrompts', false],
  ['trust_project_config', 'trustProjectConfig', false],
]

export function applyLayer(cfg: ShieldConfig, layer: ConfigLayer): void {
  const { data, source, trusted } = layer
  if (!isRecord(data)) return
  cfg.sources.push(source)
  if (trusted && 'enabled' in data) cfg.enabled = data['enabled'] !== false
  const ph = data['placeholder']
  if (typeof ph === 'string' && ph.trim()) cfg.placeholder = ph
  for (const [name, field, fromProject] of BOOLEANS) {
    if (name in data && typeof data[name] === 'boolean' && (trusted || fromProject)) {
      ;(cfg[field] as boolean) = data[name] as boolean
    }
  }
  for (const key of list(data['extra_sensitive_keys'])) {
    const norm = normKey(String(key))
    if (norm && !cfg.extraSensitiveKeys.includes(norm)) cfg.extraSensitiveKeys.push(norm)
  }
  const mayWeaken = trusted || cfg.trustProjectConfig
  for (const key of list(data['ignore_keys'])) {
    const norm = normKey(String(key))
    if (!norm) continue
    if (!mayWeaken) {
      cfg.warnings.push(`${source}: ignore_keys needs "trust_project_config" in your user config`)
      break
    }
    if (!cfg.ignoreKeys.includes(norm)) cfg.ignoreKeys.push(norm)
  }
  for (const raw of list(data['extra_patterns'])) {
    const pat = typeof raw === 'string' ? { name: 'custom', regex: raw } : raw
    if (!isRecord(pat) || typeof pat['regex'] !== 'string') continue
    try {
      new RegExp(fromPythonRegex(pat['regex']), 'gmd')
    } catch (err) {
      cfg.warnings.push(`${source}: ignoring invalid regex ${JSON.stringify(pat['regex'])}: ${String(err)}`)
      continue
    }
    cfg.extraPatterns.push({ name: String(pat['name'] ?? 'custom') || 'custom', regex: pat['regex'] })
  }
  for (const glob of list(data['exclude_paths'])) {
    if (typeof glob !== 'string' || !glob) continue
    if (!mayWeaken) {
      cfg.warnings.push(`${source}: exclude_paths needs "trust_project_config" in your user config`)
      break
    }
    cfg.excludePaths.push(glob)
  }
  const profiles = data['file_profiles']
  if (isRecord(profiles)) {
    for (const [glob, profile] of Object.entries(profiles)) {
      if (isProfile(profile)) cfg.fileProfiles.push([glob, profile])
      else cfg.warnings.push(`${source}: unknown profile ${JSON.stringify(profile)} for ${glob}`)
    }
  }
}

export function buildConfig(layers: readonly ConfigLayer[], disabled = false): ShieldConfig {
  const cfg = defaultConfig()
  for (const layer of layers) applyLayer(cfg, layer)
  if (disabled) cfg.enabled = false
  return cfg
}

/** The mod's userConfig options as a config layer (snake_case keys, as in the JSON file). */
export function optionsLayer(options: Readonly<Record<string, unknown>>): ConfigLayer {
  const data: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(options)) {
    if (v === '' || v === undefined) continue
    data[k] = v
  }
  return { data, source: 'options', trusted: true }
}

// --- path globs ------------------------------------------------------------------------

const globCache = new Map<string, RegExp>()

/** fnmatch.translate: `*` matches anything (slashes included), `?` one char, `[...]` a class. */
export function globToRegExp(glob: string): RegExp {
  const hit = globCache.get(glob)
  if (hit) return hit
  let out = ''
  let i = 0
  while (i < glob.length) {
    const c = glob[i]!
    i++
    if (c === '*') out += '.*'
    else if (c === '?') out += '.'
    else if (c === '[') {
      let j = i
      if (j < glob.length && glob[j] === '!') j++
      if (j < glob.length && glob[j] === ']') j++
      while (j < glob.length && glob[j] !== ']') j++
      if (j >= glob.length) out += '\\['
      else {
        let stuff = glob.slice(i, j).replace(/\\/g, '\\\\')
        i = j + 1
        if (stuff.startsWith('!')) stuff = '^' + stuff.slice(1)
        else if (stuff.startsWith('^')) stuff = '\\' + stuff
        out += `[${stuff}]`
      }
    } else out += c.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')
  }
  const re = new RegExp(`^(?:${out})$`, 's')
  if (globCache.size < 500) globCache.set(glob, re)
  return re
}

export function normalizePath(path: string): string {
  return path.replace(/\\/g, '/')
}

/** `path` made absolute against `cwd` (no `..` folding beyond the obvious). */
export function resolvePath(path: string, cwd: string | undefined, home?: string): string {
  let p = normalizePath(path)
  if (p === '~' || p.startsWith('~/')) p = (home ? normalizePath(home) : '~') + p.slice(1)
  const absolute = p.startsWith('/') || /^[A-Za-z]:\//.test(p)
  if (!absolute && cwd) p = normalizePath(cwd).replace(/\/+$/, '') + '/' + p.replace(/^\.\//, '')
  const parts: string[] = []
  for (const seg of p.split('/')) {
    if (seg === '.' ) continue
    if (seg === '..' && parts.length > 1) {
      parts.pop()
      continue
    }
    parts.push(seg)
  }
  return parts.join('/') || '/'
}

function pathCandidates(path: string, projectDir?: string): string[] {
  const p = normalizePath(path)
  const out = [p, basename(p)]
  if (projectDir) {
    const root = normalizePath(projectDir).replace(/\/+$/, '') + '/'
    if (p.startsWith(root)) out.push(p.slice(root.length))
  }
  return out
}

export function isExcluded(cfg: ShieldConfig, path: string | null | undefined, projectDir?: string): boolean {
  if (!path || cfg.excludePaths.length === 0) return false
  const cands = pathCandidates(path, projectDir)
  for (const glob of cfg.excludePaths) {
    const g = normalizePath(glob)
    const re = globToRegExp(g)
    const tail = g.startsWith('**/') ? globToRegExp(g.slice(3)) : null
    for (const cand of cands) {
      if (re.test(cand) || (tail && tail.test(cand))) return true
    }
  }
  return false
}

export function profileOverride(cfg: ShieldConfig, path: string | null | undefined, projectDir?: string): Profile | null {
  if (!path || cfg.fileProfiles.length === 0) return null
  const cands = pathCandidates(path, projectDir)
  for (const [glob, profile] of cfg.fileProfiles) {
    const re = globToRegExp(normalizePath(glob))
    if (cands.some(c => re.test(c))) return profile
  }
  return null
}
