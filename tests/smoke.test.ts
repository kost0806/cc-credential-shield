import { expect, test } from 'claude-code/testing'
import { Masker } from '../hooks/engine/masker'

test('engine loads in the test environment', () => {
  const r = new Masker().mask('DB_PASSWORD=hunter2hunter2\n', 'env')
  expect(r.text).toBe('DB_PASSWORD=***MASKED***\n')
})

test('a tool result is masked at session.append', async ($, on) => {
  on('session.cwd', () => ({ value: '/proj' }))
  on('session.root', () => ({ value: '/proj' }))
  on('fs.read', () => { throw new Error('ENOENT') })
  on('fs.stat', () => { throw new Error('ENOENT') })
  on('env.get', () => ({ value: undefined }))
  on('ui.toast', () => ({ value: undefined }))
  on('ui.status', () => ({ value: undefined }))
  await $.session.append({ door: 'response', origin: { kind: 'model', model: 'm' }, uuid: 'u1',
    message: { type: 'assistant', role: 'assistant', content: [{ type: 'tool_use', id: 't1', name: 'Read', input: { file_path: '/proj/.env' } }] } })
  const r = await $.session.append({ door: 'tool-result', origin: { kind: 'tool', tool: 'Read' }, uuid: 'u2',
    message: { type: 'user', role: 'user', content: [{ type: 'tool_result', tool_use_id: 't1', content: '     1\tDB_PASSWORD=hunter2hunter2\n     2\tDB_HOST=localhost' }] } })
  expect(JSON.stringify(r.message?.content)).toContain('DB_PASSWORD=***MASKED***')
  expect(JSON.stringify(r.message?.content)).toContain('DB_HOST=localhost')
})
