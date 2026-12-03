// Masking the rows a conversation keeps (session.append's message content).

import { basename, profileForCommand } from './filetypes'
import { Counter, OutputMasker, WITHHELD, type CallInfo } from './output'

export type Block = { type: string; [field: string]: unknown }

export type Calls = {
  get(id: string): CallInfo | undefined
}

function str(v: unknown): string | undefined {
  return typeof v === 'string' && v ? v : undefined
}

export function callLabel(call: CallInfo | undefined, fallback: string): string {
  if (!call) return fallback
  const path = str(call.input['file_path']) ?? str(call.input['notebook_path']) ?? str(call.input['path'])
  return path ? `${call.tool} output (${basename(path)})` : `${call.tool} output`
}

/** The tool_use blocks of a response row: [id, call]. */
export function toolUses(content: readonly Block[]): [string, CallInfo][] {
  const out: [string, CallInfo][] = []
  for (const block of content) {
    if (block.type !== 'tool_use') continue
    const id = str(block['id'])
    const name = str(block['name'])
    const input = block['input']
    if (!id || !name) continue
    out.push([id, { tool: name, input: typeof input === 'object' && input !== null ? (input as Record<string, unknown>) : {} }])
  }
  return out
}

export class RowMasker {
  /** The last `!command` the person ran, so its output is masked as what it shows. */
  lastBashInput: string | undefined

  constructor(private readonly calls: Calls) {}

  async maskBlocks(
    out: OutputMasker,
    door: string,
    originTool: string | undefined,
    content: readonly Block[],
    counter: Counter,
  ): Promise<{ content: Block[]; labels: string[] }> {
    const labels: string[] = []
    const fallbackCall: CallInfo | undefined = originTool ? { tool: originTool, input: {} } : undefined
    const masked = await Promise.all(
      content.map(async (block): Promise<Block> => {
        if (block.type === 'text' && typeof block['text'] === 'string') {
          const text = block['text']
          let next: string
          if (door === 'tool-result' || door === 'tool-message') next = await out.maskToolText(text, fallbackCall, counter)
          else if (door === 'command') next = await this.maskCommandText(out, text, counter)
          else next = out.maskAttachmentText(text, counter)
          return next === text ? block : { ...block, text: next }
        }
        if (block.type === 'tool_result') {
          const id = str(block['tool_use_id'])
          const call = (id && this.calls.get(id)) || fallbackCall
          const before = counter.count
          const value = block['content']
          let next: unknown = value
          if (typeof value === 'string') next = await out.maskToolText(value, call, counter)
          else if (Array.isArray(value)) {
            next = await Promise.all(
              value.map(async (part: unknown) => {
                const p = part as Block
                if (p && p.type === 'text' && typeof p['text'] === 'string') {
                  const t = await out.maskToolText(p['text'], call, counter)
                  return t === p['text'] ? p : { ...p, text: t }
                }
                return p
              }),
            )
          }
          if (counter.count > before) labels.push(callLabel(call, 'a tool result'))
          return next === value ? block : { ...block, content: next }
        }
        return block
      }),
    )
    return { content: masked, labels }
  }

  /** `!command` rows: the shell's stdout/stderr inside the engine's tags. */
  async maskCommandText(out: OutputMasker, text: string, counter: Counter): Promise<string> {
    const input = /<bash-input>([\s\S]*?)<\/bash-input>/.exec(text)
    if (input) this.lastBashInput = input[1]
    if (!/<bash-std(?:out|err)>/.test(text)) return out.mask(text, 'text', counter)
    const profile = this.lastBashInput ? profileForCommand(this.lastBashInput) : 'text'
    let result = ''
    let last = 0
    for (const m of text.matchAll(/(<bash-std(?:out|err)>)([\s\S]*?)(<\/bash-std(?:out|err)>)/g)) {
      result += out.mask(text.slice(last, m.index), 'text', counter)
      result += m[1] + (await out.maskStream(m[2]!, profile, counter)) + m[3]
      last = m.index + m[0].length
    }
    return result + out.mask(text.slice(last), 'text', counter)
  }
}

/** What stands in for a row when masking it failed: no text of it goes on. */
export function withheld(content: readonly Block[]): Block[] {
  return content.map(block => {
    if (block.type === 'text') return { ...block, text: WITHHELD }
    if (block.type === 'tool_result') return { ...block, content: WITHHELD }
    return block
  })
}

export function doorLabel(door: string): string {
  switch (door) {
    case 'attachment':
      return 'an attachment'
    case 'command':
      return 'command output'
    case 'hook-context':
      return "a hook's output"
    case 'delivery':
      return 'a message'
    default:
      return 'a tool result'
  }
}
