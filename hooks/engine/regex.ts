// Small regex helpers: Python-style re.sub with group offsets.

export type Match = RegExpExecArray & { indices: RegExpIndicesArray }

/** Case-insensitive spelling of a literal word without the `i` flag: ci('key') -> [Kk][Ee][Yy]. */
export function ci(word: string): string {
  let out = ''
  for (const c of word) {
    const lo = c.toLowerCase()
    const up = c.toUpperCase()
    if (lo !== up) out += `[${up}${lo}]`
    else out += /[.*+?^${}()|[\]\\/-]/.test(c) ? `\\${c}` : c
  }
  return out
}

function withFlags(re: RegExp, add: string): RegExp {
  let flags = re.flags
  for (const f of add) if (!flags.includes(f)) flags += f
  return new RegExp(re.source, flags)
}

/** Every match of `re` in `text`, with group offsets (`indices`). */
export function* matches(re: RegExp, text: string): Generator<Match> {
  const r = withFlags(re, 'gd')
  let m: RegExpExecArray | null
  while ((m = r.exec(text)) !== null) {
    yield m as Match
    if (m[0].length === 0) r.lastIndex++
  }
}

/** The first match of `re` in `text` (searching from the start), with offsets. */
export function search(re: RegExp, text: string): Match | null {
  const r = withFlags(re, 'd')
  r.lastIndex = 0
  const flags = r.flags.replace('g', '').replace('y', '')
  const once = new RegExp(r.source, flags)
  return once.exec(text) as Match | null
}

/** re.sub(re, fn, text): `fn` returns the replacement for each match. */
export function sub(re: RegExp, text: string, fn: (m: Match) => string): string {
  let out = ''
  let last = 0
  let hit = false
  for (const m of matches(re, text)) {
    hit = true
    out += text.slice(last, m.index) + fn(m)
    last = m.index + m[0].length
  }
  return hit ? out + text.slice(last) : text
}

export function group(m: Match, name: string): string | undefined {
  return m.groups?.[name]
}

/** Start offset of a named group (or the whole match for 0). */
export function start(m: Match, name?: string | number): number {
  if (name === undefined || name === 0) return m.index
  const span = typeof name === 'number' ? m.indices[name] : m.indices.groups?.[name]
  return span ? span[0] : -1
}

export function end(m: Match, name?: string | number): number {
  if (name === undefined || name === 0) return m.index + m[0].length
  const span = typeof name === 'number' ? m.indices[name] : m.indices.groups?.[name]
  return span ? span[1] : -1
}

/** The match with the span of group `name` replaced by `value`. */
export function replaceGroup(m: Match, name: string, value: string): string {
  const s = start(m, name) - m.index
  const e = end(m, name) - m.index
  return m[0].slice(0, s) + value + m[0].slice(e)
}

/** Escape a literal for use inside a RegExp. */
export function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\/-]/g, '\\$&')
}

/** Convert Python `re` syntax that JS spells differently: (?P<n>..), (?P=n). */
export function fromPythonRegex(src: string): string {
  return src.replace(/\(\?P<([A-Za-z_]\w*)>/g, '(?<$1>').replace(/\(\?P=([A-Za-z_]\w*)\)/g, '\\k<$1>')
}

/** Map string offsets to 1-based line numbers. */
export class LineIndex {
  private readonly starts: number[] = [0]

  constructor(text: string) {
    let pos = text.indexOf('\n')
    while (pos !== -1) {
      this.starts.push(pos + 1)
      pos = text.indexOf('\n', pos + 1)
    }
  }

  line(offset: number): number {
    let lo = 0
    let hi = this.starts.length
    while (lo < hi) {
      const mid = (lo + hi) >> 1
      if (this.starts[mid]! <= offset) lo = mid + 1
      else hi = mid
    }
    return lo
  }
}
