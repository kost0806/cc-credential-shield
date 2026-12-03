// What credential-shield says to the model and to the person.

import type { ShieldConfig } from './config'
import type { Profile } from './filetypes'
import type { Finding } from './masker'

export type Stats = { readonly total: number; readonly kinds: ReadonlyMap<string, number> }

export function guidance(ph: string): string {
  return (
    `credential-shield is active. Passwords, API keys, tokens, license keys, private keys and similar values in tool ` +
    `results, attached files, hook output and the user's prompts are replaced with ${ph} before you see them; the real ` +
    `values are unchanged on disk. Treat ${ph} as an opaque stand-in: do not try to recover the real value (other ` +
    `commands, encodings, partial reads), and never put ${ph} in a shell command. When you edit a file with Edit or ` +
    `Write you may keep masked text exactly as you read it, in Edit's old_string too: the real values are put back ` +
    `before the file is written, and the edit is refused if it is unclear which value a placeholder stands for. ` +
    `If a task needs a secret's value, ask the user.`
  )
}

export function restoreFailed(ph: string, why: string, unresolved: readonly string[]): string {
  const lines = unresolved.length
    ? ' Lines that could not be matched: ' + unresolved.slice(0, 5).map(u => JSON.stringify(u.slice(0, 200))).join('; ') + '.'
    : ''
  return (
    `credential-shield blocked this edit: it contains the mask placeholder ${ph}, which stands for a real secret, ` +
    `and the real value could not be identified (${why}).${lines} Writing the placeholder would overwrite the secret. ` +
    'Keep masked lines byte-for-byte as you read them, or leave them out of the edit, or ask the user to change the secret themselves.'
  )
}

export function statusText(cfg: ShieldConfig, stats: Stats): string {
  const kinds = [...stats.kinds].map(([k, n]) => `${k} ×${n}`).join(', ')
  const lines = [
    `credential-shield ${cfg.enabled ? 'is on' : 'is OFF'} · placeholder ${cfg.placeholder}`,
    `masked this session: ${stats.total}${kinds ? ` (${kinds})` : ''}`,
    `prompts: ${cfg.maskPrompts ? 'masked' : 'not masked'} · restore on write: ${cfg.restoreOnWrite ? 'on' : 'off'}`,
    `config files: ${cfg.sources.filter(s => s !== 'options').join(', ') || 'none (mod options only)'}`,
  ]
  if (cfg.extraSensitiveKeys.length) lines.push(`extra keys: ${cfg.extraSensitiveKeys.join(', ')}`)
  if (cfg.extraPatterns.length) lines.push(`extra patterns: ${cfg.extraPatterns.map(p => p.name).join(', ')}`)
  if (cfg.excludePaths.length) lines.push(`excluded: ${cfg.excludePaths.join(', ')}`)
  for (const w of cfg.warnings) lines.push(`warning: ${w}`)
  return lines.join('\n')
}

/** What a scan found: kinds, keys and line numbers, never the values. */
export function scanReport(path: string, profile: Profile, findings: readonly Finding[]): string {
  if (findings.length === 0) return `${path} (${profile}): nothing to mask`
  const rows = findings.slice(0, 50).map(f => `  line ${f.line}: ${f.kind}${f.key ? ` (${f.key})` : ''}`)
  if (findings.length > 50) rows.push(`  … ${findings.length - 50} more`)
  return [`${path} (${profile}): ${findings.length} value${findings.length === 1 ? '' : 's'} would be masked`, ...rows].join('\n')
}
