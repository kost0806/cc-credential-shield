// Put real secret values back when Claude writes the placeholder into a file.
//
// Claude only ever sees ***MASKED***. When it then writes or edits a file and
// keeps a masked line (for example, rewrites a whole .env to add one key), the
// placeholder would overwrite the real secret on disk. These helpers map each
// placeholder back to the value it hid, using the current file on disk:
//
//   * a line identical to a masked line of the file gets the real line back;
//   * otherwise the placeholder is matched by the text in front of it on the
//     same line (DB_PASSWORD=) against the masked file.
//
// Anything that cannot be resolved unambiguously throws a RestoreError, and the
// caller refuses the tool call instead of writing a placeholder to disk.

import { escapeRegExp } from './regex'

export class RestoreError extends Error {
  readonly unresolved: readonly string[]

  constructor(message: string, unresolved: readonly string[] = []) {
    super(message)
    this.name = 'RestoreError'
    this.unresolved = unresolved
  }
}

const AMBIGUOUS = Symbol('ambiguous')

function stripCr(s: string): string {
  return s.endsWith('\r') ? s.slice(0, -1) : s
}

function countOf(s: string, sub: string): number {
  return s.split(sub).length - 1
}

/** Regex source matching the real text behind a masked fragment; each placeholder captures one line's worth. */
function captureSource(masked: string, placeholder: string): string {
  const parts = masked.split(placeholder)
  let out = ''
  parts.forEach((part, i) => {
    out += escapeRegExp(part)
    if (i < parts.length - 1) {
      const next = parts[i + 1]
      out += next === '' && i + 1 === parts.length - 1 ? '([^\\r\\n]+)' : '([^\\r\\n]+?)'
    }
  })
  return out
}

class MaskedFile {
  private readonly ph: string
  private readonly lineMap = new Map<string, string[]>() // masked line -> real lines, in file order
  private readonly prefixMap = new Map<string, string[] | typeof AMBIGUOUS>()

  constructor(realText: string, maskedText: string, placeholder: string) {
    this.ph = placeholder
    const real = realText.split('\n').map(stripCr)
    const masked = maskedText.split('\n').map(stripCr)
    if (real.length !== masked.length) throw new RestoreError('internal error: masking changed the line count')
    masked.forEach((m, i) => {
      if (!m.includes(placeholder)) return
      const r = real[i]!
      const reals = this.lineMap.get(m)
      if (reals) reals.push(r)
      else this.lineMap.set(m, [r])
      const vals = this.valuesOf(m, r)
      if (vals === null) return
      const key = prefixKey(m, placeholder)
      const prev = this.prefixMap.get(key)
      this.prefixMap.set(key, prev === undefined || sameList(prev, vals) ? vals : AMBIGUOUS)
    })
  }

  private valuesOf(maskedLine: string, realLine: string): string[] | null {
    const m = new RegExp('^' + captureSource(maskedLine, this.ph) + '$').exec(realLine)
    return m ? m.slice(1) : null
  }

  /**
   * The line with real values, or null if it cannot be resolved. `occurrence`
   * picks among identical masked lines (YAML block scalars, key bodies): the
   * n-th copy in the new text gets the n-th real line.
   */
  restoreLine(line: string, occurrence = 0): string | null {
    const cr = line.endsWith('\r') ? '\r' : ''
    const core = stripCr(line)
    const reals = this.lineMap.get(core)
    if (reals && reals.length) {
      if (new Set(reals).size === 1) return reals[0] + cr
      if (occurrence < reals.length) return reals[occurrence] + cr
      return null
    }
    const vals = this.prefixMap.get(prefixKey(core, this.ph))
    if (vals === undefined || vals === AMBIGUOUS) return null
    const pieces = core.split(this.ph)
    let out = pieces[0]!
    vals.forEach((val, i) => {
      out += val + (pieces[i + 1] ?? '')
    })
    return out + cr
  }
}

function prefixKey(line: string, ph: string): string {
  return JSON.stringify([line.split(ph)[0]!.trim(), countOf(line, ph)])
}

function sameList(a: readonly string[] | typeof AMBIGUOUS, b: readonly string[]): boolean {
  return a !== AMBIGUOUS && a.length === b.length && a.every((x, i) => x === b[i])
}

/** Restore every placeholder in `newContent` (Write tool). */
export function restoreContent(realText: string, maskedText: string, newContent: string, placeholder: string): string {
  if (!newContent.includes(placeholder)) return newContent
  const mf = new MaskedFile(realText, maskedText, placeholder)
  const unresolved: string[] = []
  const seen = new Map<string, number>()
  const out = newContent.split('\n').map(line => {
    if (!line.includes(placeholder)) return line
    const key = stripCr(line)
    const occurrence = seen.get(key) ?? 0
    seen.set(key, occurrence + 1)
    const real = mf.restoreLine(line, occurrence)
    if (real === null) {
      unresolved.push(key)
      return line
    }
    return real
  })
  if (unresolved.length) throw new RestoreError('could not match masked lines to the file on disk', unresolved)
  return out.join('\n')
}

/** [old, new] with real values for an Edit tool call. */
export function restoreEdit(
  realText: string,
  maskedText: string,
  oldString: string,
  newString: string,
  placeholder: string,
  replaceAll = false,
): [string, string] {
  const ph = placeholder
  if (!oldString.includes(ph) && !newString.includes(ph)) return [oldString, newString]
  const mf = new MaskedFile(realText, maskedText, ph)

  const slots: [string, string][] = [] // [line prefix, real value] for each placeholder in old_string
  let realOld = oldString
  if (oldString.includes(ph)) {
    let found = [...realText.matchAll(new RegExp(captureSource(oldString, ph), 'g'))]
    if (found.length === 0 && realText.includes('\r\n') && !oldString.includes('\r\n')) {
      // CRLF files: retry with \r\n line endings.
      found = [...realText.matchAll(new RegExp(captureSource(oldString.replace(/\n/g, '\r\n'), ph), 'g'))]
    }
    if (found.length === 0) throw new RestoreError('old_string with masked values was not found in the file')
    if (found.length > 1 && !replaceAll) {
      throw new RestoreError('old_string with masked values matches more than one place in the file')
    }
    const caps = found[0]!.slice(1)
    if (found.length > 1 && found.slice(1).some(m => !sameList(m.slice(1), caps))) {
      throw new RestoreError('replace_all would replace different hidden values')
    }
    realOld = found[0]![0]
    if (realOld.includes('\r\n') && !oldString.includes('\r')) realOld = realOld.replace(/\r\n/g, '\n') // keep the caller's style
    let pos = 0
    for (const cap of caps) {
      const idx = oldString.indexOf(ph, pos)
      const lineStart = oldString.lastIndexOf('\n', idx - 1) + 1
      slots.push([oldString.slice(lineStart, idx).trim(), cap!])
      pos = idx + ph.length
    }
  }

  if (!newString.includes(ph)) return [realOld, newString]

  // Placeholders in new_string: use the value whose line prefix matches.
  const newSlots: [number, string][] = []
  for (let idx = newString.indexOf(ph); idx !== -1; idx = newString.indexOf(ph, idx + ph.length)) {
    const lineStart = newString.lastIndexOf('\n', idx - 1) + 1
    newSlots.push([idx, newString.slice(lineStart, idx).trim()])
  }

  const used = slots.map(() => false)
  const values: (string | null)[] = newSlots.map(() => null)
  newSlots.forEach(([, prefix], n) => {
    const cand = slots.findIndex(([p], i) => p === prefix && !used[i])
    if (cand !== -1) {
      values[n] = slots[cand]![1]
      used[cand] = true
    }
  })
  let remainingNew = values.flatMap((v, n) => (v === null ? [n] : []))
  const remainingOld = used.flatMap((u, i) => (u ? [] : [i]))
  if (remainingNew.length && remainingNew.length === remainingOld.length) {
    remainingNew.forEach((n, k) => {
      values[n] = slots[remainingOld[k]!]![1] // renamed keys keep their order
    })
    remainingNew = []
  }
  const unresolved: string[] = []
  for (const n of remainingNew) {
    // Fall back to the file: a line with the same text before the placeholder.
    const at = newSlots[n]![0]
    const lineStart = newString.lastIndexOf('\n', at - 1) + 1
    const lineEnd = newString.indexOf('\n', at)
    const line = newString.slice(lineStart, lineEnd === -1 ? newString.length : lineEnd)
    if (countOf(line, ph) === 1) {
      const realLine = mf.restoreLine(line)
      if (realLine !== null) {
        const [before, after] = line.split(ph) as [string, string]
        const core = stripCr(realLine)
        const tail = stripCr(after)
        if (core.startsWith(before) && core.endsWith(tail)) {
          values[n] = core.slice(before.length, core.length - tail.length)
          continue
        }
      }
    }
    unresolved.push(stripCr(line))
  }
  if (unresolved.length) throw new RestoreError('could not tell which hidden value belongs to the placeholder', unresolved)

  let out = ''
  let pos = 0
  newSlots.forEach(([idx], n) => {
    out += newString.slice(pos, idx) + values[n]
    pos = idx + ph.length
  })
  return [realOld, out + newString.slice(pos)]
}
