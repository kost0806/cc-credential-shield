// credential-shield: credentials never reach the model.
//
// Every row the conversation keeps passes `session.append`; the rows that carry
// what tools, files and hooks hand the model (tool results, attachments, hook
// context, command output, deliveries) are masked there before they are stored
// or sent. Attachments are masked again at `prompt.attachment`, where the ones
// rendered per request take their text. The person's own prompt is masked at
// `prompt.submit`.
//
// The model only ever sees the placeholder. When it writes the placeholder back
// (Edit, Write), `tool.call` puts the real values back from the file on disk
// before the tool runs, or refuses the call when it cannot tell which value a
// placeholder stands for; `tool.check` refuses a shell command or notebook cell
// that would write the placeholder somewhere.

import type { EngineInterface, PluginOptions, Register } from 'claude-code'

import { buildConfig, optionsLayer, resolvePath, type ConfigLayer, type ShieldConfig } from './engine/config'
import { basename } from './engine/filetypes'
import { Masker } from './engine/masker'
import { Counter, OutputMasker, WITHHELD, attachmentPath, type CallInfo, type FileProbe } from './engine/output'
import { RestoreError, restoreContent, restoreEdit } from './engine/restore'
import { RowMasker, doorLabel, toolUses, withheld } from './engine/rows'
import { guidance, restoreFailed, scanReport, statusText } from './engine/messages'

type Shield = { readonly cfg: ShieldConfig; readonly masker: Masker; readonly home: string | undefined }

const CONFIG_FILE = '.claude/credential-shield.json'
const COMMAND = 'credential-shield'
const MAX_CALLS = 2000

// Doors whose rows carry what tools, files, hooks and peers hand the model.
const MASKED_DOORS = ['tool-result', 'tool-message', 'attachment', 'hook-context', 'command', 'delivery'] as const

// Engine prose that never holds file or command content.
const PROSE_ATTACHMENTS = new Set([
  'todo_reminder', 'task_reminder', 'skill_listing', 'deferred_tools_delta', 'agent_listing_delta',
  'mcp_instructions_delta', 'plan_mode', 'plan_mode_reentry', 'plan_mode_exit', 'auto_mode',
  'auto_mode_exit', 'output_style', 'token_usage', 'budget_usd', 'date_change', 'critical_system_reminder',
])

// The module's own state: a reload starts it over.
let pluginOptions: PluginOptions = {}
let loading: Promise<Shield> | null = null
const calls = new Map<string, CallInfo>() // tool_use_id -> the call, from the model's response rows
const rows = new RowMasker(calls)
const stats = { total: 0, kinds: new Map<string, number>() }

function isTruthy(v: string | undefined): boolean {
  return /^(1|true|yes|on)$/i.test((v ?? '').trim())
}

// -- configuration -----------------------------------------------------------------------

async function readJson($: EngineInterface, path: string, warnings: string[]): Promise<unknown> {
  let text: string
  try {
    text = await $.fs.read(path)
  } catch {
    return undefined // no such file
  }
  try {
    return JSON.parse(text) as unknown
  } catch (err) {
    warnings.push(`${path}: not valid JSON (${String(err)})`)
    return undefined
  }
}

async function loadShield($: EngineInterface): Promise<Shield> {
  const warnings: string[] = []
  const layers: ConfigLayer[] = [optionsLayer(pluginOptions)]
  let home: string | undefined
  let disabled = false
  try {
    disabled = isTruthy(await $.env.get('CREDENTIAL_SHIELD_DISABLED'))
    home = (await $.env.get('HOME')) || (await $.env.get('USERPROFILE')) || undefined
    const userPath = home ? resolvePath(`~/${CONFIG_FILE}`, undefined, home) : undefined
    if (userPath) layers.push({ data: await readJson($, userPath, warnings), source: userPath, trusted: true })
    const projectPath = resolvePath(CONFIG_FILE, await $.session.root(), home)
    if (projectPath !== userPath) {
      layers.push({ data: await readJson($, projectPath, warnings), source: projectPath, trusted: false })
    }
    const explicit = await $.env.get('CREDENTIAL_SHIELD_CONFIG')
    if (explicit) {
      const path = resolvePath(explicit, await $.session.cwd(), home)
      layers.push({ data: await readJson($, path, warnings), source: path, trusted: true })
    }
  } catch (err) {
    warnings.push(`could not read the configuration: ${String(err)}`)
  }
  const cfg = buildConfig(layers, disabled)
  cfg.warnings.unshift(...warnings)
  return { cfg, masker: new Masker(cfg), home }
}

function shieldOf($: EngineInterface): Promise<Shield> {
  loading ??= loadShield($)
  return loading
}

function probeWith($: EngineInterface): FileProbe {
  const known = new Map<string, boolean>()
  return async paths => {
    const files = new Set<string>()
    await Promise.all(
      paths.map(async path => {
        let isFile = known.get(path)
        if (isFile === undefined) {
          isFile = await $.fs.stat(path).then(
            s => s.kind === 'file',
            () => false,
          )
          known.set(path, isFile)
        }
        if (isFile) files.add(path)
      }),
    )
    return files
  }
}

async function outputMasker($: EngineInterface, shield: Shield): Promise<OutputMasker> {
  return new OutputMasker(shield.masker, await $.session.cwd(), probeWith($), shield.home)
}

function report($: EngineInterface, shield: Shield, counter: Counter, where: string): void {
  if (counter.count === 0) return
  stats.total += counter.count
  for (const kind of counter.kinds) stats.kinds.set(kind, (stats.kinds.get(kind) ?? 0) + 1)
  if (!shield.cfg.notify) return
  $.ui.toast(`credential-shield: masked ${counter.count} value${counter.count === 1 ? '' : 's'} in ${where}`, {
    place: 'bar',
    key: 'masked',
    timeoutMs: 6000,
  })
  $.ui.status(`credential-shield · ${stats.total} masked`)
}

async function scanFile($: EngineInterface, shield: Shield, target: string): Promise<string> {
  const out = await outputMasker($, shield)
  const path = out.resolve(target)
  let text: string
  try {
    text = await $.fs.read(path)
  } catch (err) {
    return `credential-shield: cannot read ${path}: ${String(err)}`
  }
  if (out.excluded(path)) return `${path}: excluded by exclude_paths`
  const profile = out.profileForFile(path, text)
  return scanReport(path, profile, shield.masker.mask(text, profile).findings)
}

// -- hooks --------------------------------------------------------------------------------

export const register: Register = (on, options) => {
  pluginOptions = options

  on('session.start', async ($, e, next) => {
    void shieldOf($)
    await $.command.register({
      name: COMMAND,
      description: 'credential-shield: status, scan <file>, reload',
      argumentHint: '[status | scan <file> | reload]',
    })
    return next(e)
  })

  // Learn each call's input from the model's response, so its result is masked
  // as the file or command it shows.
  on('session.append', { door: 'response' }, ($, e, next) => {
    for (const [id, call] of toolUses(e.message.content)) {
      calls.set(id, call)
      if (calls.size > MAX_CALLS) calls.delete(calls.keys().next().value!)
    }
    return next(e)
  })

  on('session.append', { door: [...MASKED_DOORS] }, async ($, e, next) => {
    const shield = await shieldOf($)
    if (!shield.cfg.enabled) return next(e)
    if (e.door === 'attachment' && e.message.name && PROSE_ATTACHMENTS.has(e.message.name)) return next(e)
    const counter = new Counter()
    const originTool = e.origin.kind === 'tool' ? e.origin.tool : undefined
    const out = await outputMasker($, shield)
    const { content, labels } = await rows.maskBlocks(out, e.door, originTool, e.message.content, counter)
    if (counter.count === 0) return next(e)
    report($, shield, counter, labels[0] ?? doorLabel(e.door))
    return next({ ...e, message: { ...e.message, content } })
  }).catch(($, e, next) =>
    next.called ? next(e) : next({ ...e, message: { ...e.message, content: withheld(e.message.content) } }),
  )

  // Attachments the engine renders per request (a mentioned file, a changed file,
  // instruction files ...) take their text here.
  on('prompt.attachment', async ($, e, next) => {
    const shield = await shieldOf($)
    if (!shield.cfg.enabled || PROSE_ATTACHMENTS.has(e.type)) return next(e)
    const counter = new Counter()
    const out = await outputMasker($, shield)
    const text = out.maskAttachmentText(e.text, counter)
    if (counter.count === 0) return next(e)
    const path = attachmentPath(e.text)
    report($, shield, counter, path ? `an attached file (${basename(path)})` : 'an attachment')
    return next({ ...e, text })
  }).catch(($, e, next) => (next.called ? next(e) : next({ ...e, text: WITHHELD })))

  // What the person types or pastes.
  on('prompt.submit', async ($, e, next) => {
    if (e.command || (e.isMeta && !e.turnId)) return next(e)
    const shield = await shieldOf($)
    if (!shield.cfg.enabled || !shield.cfg.maskPrompts) return next(e)
    const counter = new Counter()
    const out = await outputMasker($, shield)
    const text = out.maskNumbered(e.text, 'text', counter) ?? out.mask(e.text, 'text', counter)
    if (counter.count === 0) return next(e)
    report($, shield, counter, 'your prompt')
    return next({ ...e, text })
  }).catch(($, e, next) => (next.called ? next(e) : { drop: 'credential-shield could not check this prompt for credentials.' }))

  // Edits that write the placeholder: put the real values back, or refuse.
  on('tool.call', { tool: ['Edit', 'Write'] }, async ($, e, next) => {
    const shield = await shieldOf($)
    const ph = shield.cfg.placeholder
    if (!shield.cfg.enabled) return next(e)
    const payload = e.tool === 'Edit' ? `${e.old_string}\n${e.new_string}` : e.content
    if (!payload.includes(ph)) return next(e)
    if (!shield.cfg.restoreOnWrite) return { deny: restoreFailed(ph, 'restoring masked values is turned off', []) }

    const out = await outputMasker($, shield)
    const path = out.resolve(e.file_path)
    let real: string
    try {
      real = await $.fs.read(path)
    } catch {
      return { deny: restoreFailed(ph, 'the file does not exist yet, so there is no real value to restore', []) }
    }
    const masked = shield.masker.mask(real, out.profileForFile(path, real)).text
    try {
      if (e.tool === 'Edit') {
        const [oldString, newString] = restoreEdit(real, masked, e.old_string, e.new_string, ph, e.replace_all === true)
        if ((oldString + newString).includes(ph)) throw new RestoreError('some placeholders could not be resolved')
        return next({ ...e, old_string: oldString, new_string: newString })
      }
      const content = restoreContent(real, masked, e.content, ph)
      if (content.includes(ph)) throw new RestoreError('some placeholders could not be resolved')
      return next({ ...e, content })
    } catch (err) {
      if (err instanceof RestoreError) return { deny: restoreFailed(ph, err.message, err.unresolved) }
      throw err
    }
  }).catch(($, e, next) => (next.called ? next(e) : { deny: 'credential-shield could not check this edit for masked values.' }))

  // A shell command or notebook cell holding the placeholder would write it over
  // the real secret (or send it somewhere): refuse it.
  on('tool.check', { tool: /^(?:Bash|PowerShell|NotebookEdit)$/ }, async ($, e, next) => {
    const shield = await shieldOf($)
    const ph = shield.cfg.placeholder
    if (!shield.cfg.enabled) return next(e)
    const input = (e.input ?? {}) as Record<string, unknown>
    const text = [input['command'], input['new_source']].filter(v => typeof v === 'string').join('\n')
    if (!text.includes(ph)) return next(e)
    const reason =
      e.tool === 'NotebookEdit'
        ? `credential-shield: the new cell contains the mask placeholder ${ph}; it stands for a hidden secret and cannot be written.`
        : `credential-shield: this command contains the mask placeholder ${ph}. It stands for a real secret you were not shown, ` +
          'so writing it anywhere would destroy that secret. Leave the secret out of the command, or ask the user to run it.'
    return { decision: 'deny' as const, reason }
  }).catch(() => ({ decision: 'deny' as const, reason: 'credential-shield could not check this command for masked values.' }))

  // Tell the model what the placeholder means.
  on('prompt.compose', async ($, e, next) => {
    const composed = await next(e)
    const shield = await shieldOf($)
    if (!shield.cfg.enabled) return composed
    const section = { id: `${COMMAND}:guidance`, text: guidance(shield.cfg.placeholder), scope: 'session' as const }
    return { sections: [...composed.sections, section] }
  })

  on('command.run', { command: COMMAND }, async ($, e) => {
    const [verb = 'status', ...rest] = e.args.trim().split(/\s+/).filter(Boolean)
    if (verb === 'reload') loading = null
    const shield = await shieldOf($)
    let text: string
    if (verb === 'scan') text = rest.length ? await scanFile($, shield, rest.join(' ')) : 'usage: /credential-shield scan <file>'
    else text = (verb === 'reload' ? 'credential-shield: configuration reloaded.\n' : '') + statusText(shield.cfg, stats)
    return { text, isTextDisplayOnly: true as const }
  })
}
