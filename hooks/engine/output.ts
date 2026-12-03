// Mask what tools and the engine hand the model, knowing the shapes they use:
// cat -n style file views (Read, edit snippets, mentioned files), unified diffs,
// `==> file <==` sections and grep's `path:12:` prefixes.

import { isExcluded, profileOverride, resolvePath, type ShieldConfig } from './config'
import { dirname, profileForCommand, profileForPath, type Profile } from './filetypes'
import type { Masker } from './masker'

export const WITHHELD = '[credential-shield: content withheld because masking failed]'

export class Counter {
  count = 0
  readonly kinds = new Set<string>()
  readonly keys = new Set<string>()
}

/** Which of these absolute paths are regular files. */
export type FileProbe = (paths: readonly string[]) => Promise<ReadonlySet<string>>

/** What we know about the call a tool result answers. */
export type CallInfo = { readonly tool: string; readonly input: Readonly<Record<string, unknown>> }

// Tools whose output never contains file or command content.
const SKIP_TOOLS = new Set([
  'Glob', 'TodoWrite', 'ToolSearch', 'AskUserQuestion', 'ExitPlanMode', 'EnterPlanMode',
  'TaskCreate', 'TaskUpdate', 'TaskList', 'TaskGet', 'TaskStop', 'ScheduleWakeup',
  'CronCreate', 'CronList', 'CronDelete', 'ListAgents', 'EnterWorktree', 'ExitWorktree',
])
const FILE_TOOLS = new Set(['Read', 'Edit', 'Write', 'MultiEdit', 'NotebookEdit', 'NotebookRead'])
const SHELL_TOOLS = new Set(['Bash', 'BashOutput', 'TaskOutput', 'PowerShell', 'KillShell', 'Monitor'])

const NUMBERED = /^(\s*\d+)(\t|→)(.*)$/s
const DIFF_GIT = /^diff --git a\/(.+?) b\/(.+)$/
const TAIL_HEADER = /^==> (.+) <==$/
const GREP_NUMBERED = /([:-])(\d+)\1/g
const MAX_LINES = 20000
const MAX_PROBES = 400

function str(v: unknown): string | undefined {
  return typeof v === 'string' && v ? v : undefined
}

export class OutputMasker {
  readonly masker: Masker
  readonly cfg: ShieldConfig
  readonly cwd: string
  readonly home: string | undefined
  private readonly probe: FileProbe

  constructor(masker: Masker, cwd: string, probe: FileProbe, home?: string) {
    this.masker = masker
    this.cfg = masker.cfg
    this.cwd = cwd
    this.home = home
    this.probe = probe
  }

  get ph(): string {
    return this.masker.ph
  }

  resolve(path: string): string {
    return resolvePath(path, this.cwd, this.home)
  }

  excluded(path: string | undefined): boolean {
    return !!path && isExcluded(this.cfg, this.resolve(path), this.cwd)
  }

  profileForFile(path: string | undefined, content?: string | null): Profile {
    const override = path ? profileOverride(this.cfg, this.resolve(path), this.cwd) : null
    return profileForPath(path, content, override)
  }

  /** Mask one text; never throws (fails closed with WITHHELD). */
  mask(text: string, profile: Profile, counter: Counter): string {
    if (!text) return text
    try {
      const res = this.masker.mask(text, profile)
      counter.count += res.findings.length
      for (const f of res.findings) {
        counter.kinds.add(f.kind)
        if (f.key) counter.keys.add(f.key)
      }
      return res.text
    } catch {
      counter.count += 1
      counter.kinds.add('error')
      return WITHHELD
    }
  }

  // -- file views ------------------------------------------------------------------------

  /**
   * A text whose lines are `   12\tcontent` (or `12→content`) for at least one
   * run: each run is masked as the file it shows, the rest as plain text.
   * Returns null when no line is numbered.
   */
  maskNumbered(text: string, profile: Profile | ((body: string) => Profile), counter: Counter): string | null {
    const lines = text.split('\n')
    const parsed = lines.map(line => NUMBERED.exec(line))
    if (!parsed.some(Boolean)) return null
    const out: string[] = []
    let i = 0
    while (i < lines.length) {
      if (!parsed[i]) {
        let j = i
        while (j < lines.length && !parsed[j]) j++
        out.push(this.mask(lines.slice(i, j).join('\n'), 'text', counter))
        i = j
        continue
      }
      let j = i
      while (j < lines.length && parsed[j]) j++
      const run = parsed.slice(i, j) as RegExpExecArray[]
      const body = run.map(m => m[3]!).join('\n')
      const prof = typeof profile === 'function' ? profile(body) : profile
      const masked = this.mask(body, prof, counter).split('\n')
      if (masked.length === run.length) run.forEach((m, k) => out.push(m[1]! + m[2]! + masked[k]))
      else run.forEach(m => out.push(m[1]! + m[2]! + WITHHELD))
      i = j
    }
    return out.join('\n')
  }

  /** A file's content shown with or without line numbers. */
  maskFileView(text: string, path: string | undefined, counter: Counter): string {
    if (this.excluded(path)) return text
    const numbered = this.maskNumbered(text, body => this.profileForFile(path, body), counter)
    return numbered ?? this.mask(text, this.profileForFile(path, text), counter)
  }

  // -- diffs and command output ----------------------------------------------------------

  /** Unified-diff lines: strip +/-/space markers, mask, re-attach. */
  maskDiffLines(lines: readonly string[], profile: Profile, counter: Counter): string[] {
    const contentIdx: number[] = []
    const content: string[] = []
    lines.forEach((line, i) => {
      if ('+- '.includes(line[0] ?? 'x') && line.length > 0 && !line.startsWith('+++ ') && !line.startsWith('--- ')) {
        contentIdx.push(i)
        content.push(line.slice(1))
      }
    })
    const out = [...lines]
    if (content.length) {
      const masked = this.mask(content.join('\n'), profile, counter).split('\n')
      contentIdx.forEach((i, k) => {
        out[i] = lines[i]!.charAt(0) + (masked.length === content.length ? masked[k]! : WITHHELD)
      })
    }
    const isContent = new Set(contentIdx)
    lines.forEach((line, i) => {
      if (!isContent.has(i) && line) out[i] = this.mask(line, 'text', counter)
    })
    return out
  }

  /** Command output; follows `diff --git` and `==> file <==` sections. */
  async maskStream(text: string, defaultProfile: Profile, counter: Counter): Promise<string> {
    if (!text) return text
    const hasSections = text.includes('diff --git ') || text.includes('\n+++ ') || text.includes('==> ')
    if (!hasSections) {
      if (defaultProfile === 'text') return this.maskLinesByPrefix(text, 'text', [this.cwd], counter)
      return this.mask(text, defaultProfile, counter)
    }
    type Section = { kind: 'plain' | 'diff'; profile: Profile; lines: string[] }
    const lines = text.split('\n')
    const sections: Section[] = []
    let cur: Section = { kind: 'plain', profile: defaultProfile, lines: [] }
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i]!
      const git = DIFF_GIT.exec(line)
      if (git) {
        sections.push(cur)
        cur = { kind: 'diff', profile: this.profileForFile(git[2]), lines: [line] }
        continue
      }
      if (line.startsWith('--- ') && lines[i + 1]?.startsWith('+++ ') && cur.kind !== 'diff') {
        sections.push(cur)
        let target = lines[i + 1]!.slice(4).split('\t')[0]!.trim()
        if (target.startsWith('b/')) target = target.slice(2)
        cur = { kind: 'diff', profile: this.profileForFile(target), lines: [line] }
        continue
      }
      const tail = TAIL_HEADER.exec(line)
      if (tail) {
        sections.push(cur)
        cur = { kind: 'plain', profile: this.profileForFile(tail[1]), lines: [line] }
        continue
      }
      cur.lines.push(line)
    }
    sections.push(cur)

    const out: string[] = []
    for (const sec of sections) {
      if (sec.lines.length === 0) continue
      if (sec.kind === 'diff') out.push(...this.maskDiffLines(sec.lines, sec.profile, counter))
      else if (sec.profile === 'text') out.push(await this.maskLinesByPrefix(sec.lines.join('\n'), 'text', [this.cwd], counter))
      else out.push(this.mask(sec.lines.join('\n'), sec.profile, counter))
    }
    return out.join('\n')
  }

  /** grep-like output: the profile is chosen per line from its `path:12:` prefix. */
  async maskLinesByPrefix(text: string, defaultProfile: Profile, baseDirs: readonly string[], counter: Counter): Promise<string> {
    const lines = text.split('\n')
    const head = lines.slice(0, MAX_LINES)
    const cands = head.map(line => (line.length <= 8192 && /[:-]/.test(line) ? prefixCandidates(line) : []))

    // Probe the likeliest prefixes first (`path:12:`), then bare `path:` ones.
    const wanted: string[] = []
    const seen = new Set<string>()
    const want = (cand: string) => {
      for (const base of baseDirs) {
        const full = resolvePath(cand, base, this.home)
        if (!seen.has(full) && wanted.length < MAX_PROBES) {
          seen.add(full)
          wanted.push(full)
        }
      }
    }
    for (const list of cands) for (const c of list) if (c.numbered) want(c.path)
    for (const list of cands) for (const c of list) if (!c.numbered && !/\s/.test(c.path)) want(c.path)
    const files = wanted.length ? await this.probe(wanted) : new Set<string>()

    const profiles = new Map<string, Profile>()
    const out = head.map((line, i) => {
      const hit = cands[i]!.find(c => baseDirs.some(base => files.has(resolvePath(c.path, base, this.home))))
      if (!hit) return this.mask(line, defaultProfile, counter)
      if (this.excluded(hit.path)) return line
      let prof = profiles.get(hit.path)
      if (prof === undefined) profiles.set(hit.path, (prof = this.profileForFile(hit.path)))
      return line.slice(0, hit.cut) + this.mask(line.slice(hit.cut), prof, counter)
    })
    return [...out, ...lines.slice(MAX_LINES)].join('\n')
  }

  // -- a tool's result -------------------------------------------------------------------

  /** The text a tool result shows the model, masked for the call it answers. */
  async maskToolText(text: string, call: CallInfo | undefined, counter: Counter): Promise<string> {
    if (!text) return text
    const tool = call?.tool ?? 'unknown'
    if (SKIP_TOOLS.has(tool)) return text
    const input = call?.input ?? {}
    if (FILE_TOOLS.has(tool)) {
      const path = str(input['file_path']) ?? str(input['notebook_path']) ?? str(input['path'])
      return this.maskFileView(text, path, counter)
    }
    if (SHELL_TOOLS.has(tool)) {
      return this.maskStream(text, profileForCommand(str(input['command'])), counter)
    }
    if (tool === 'Grep') {
      const target = str(input['path'])
      const bases = [this.cwd]
      let profile: Profile = 'text'
      if (target) {
        const full = this.resolve(target)
        const isFile = (await this.probe([full])).has(full)
        if (isFile) {
          if (this.excluded(full)) return text
          profile = this.profileForFile(full)
          bases.push(dirname(full))
        } else bases.push(full)
      }
      return this.maskLinesByPrefix(text, profile, bases, counter)
    }
    const numbered = this.maskNumbered(text, 'text', counter)
    return numbered ?? this.mask(text, 'text', counter)
  }

  /** An engine attachment (a mentioned file, a changed file, a hook's context ...). */
  maskAttachmentText(text: string, counter: Counter): string {
    if (!text) return text
    const path = attachmentPath(text)
    if (path && this.excluded(path)) return text
    const numbered = this.maskNumbered(text, body => this.profileForFile(path, body), counter)
    if (numbered !== null) return numbered
    return this.mask(text, path ? this.profileForFile(path, text) : 'text', counter)
  }
}

type PrefixCandidate = { path: string; cut: number; numbered: boolean }

/** `path:12:text` / `path-12-text` / `path:text` splits, likeliest first. */
function prefixCandidates(line: string): PrefixCandidate[] {
  const out: PrefixCandidate[] = []
  let tried = 0
  GREP_NUMBERED.lastIndex = 0
  for (let m = GREP_NUMBERED.exec(line); m && tried <= 6; m = GREP_NUMBERED.exec(line)) {
    const path = line.slice(0, m.index)
    if (!path) break
    tried++
    out.push({ path, cut: m.index + m[0].length, numbered: true })
  }
  let pos = line.indexOf(':')
  tried = 0
  while (pos > 0 && tried < 4) {
    out.push({ path: line.slice(0, pos), cut: pos + 1, numbered: false })
    tried++
    pos = line.indexOf(':', pos + 1)
  }
  return out
}

const ATTACHMENT_PATHS = [
  /"(?:file_path|notebook_path|path)"\s*:\s*"((?:[^"\\]|\\.)+)"/,
  /^Note: (\S.*?) was (?:modified|changed|edited)\b/m,
  /^Contents of (\S.*?)(?: \(|:\s*$)/m,
]

/** The file an attachment shows, from the engine's framing ("Called the Read tool with ... {file_path}"). */
export function attachmentPath(text: string): string | undefined {
  for (const re of ATTACHMENT_PATHS) {
    const m = re.exec(text.slice(0, 4000))
    if (m) {
      try {
        return re === ATTACHMENT_PATHS[0] ? (JSON.parse(`"${m[1]}"`) as string) : m[1]
      } catch {
        return m[1]
      }
    }
  }
  return undefined
}

