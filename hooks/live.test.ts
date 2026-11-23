// Run with `claude plugin test`, from the repo's root. The hooks here stand for the
// engine: the filter's run is answered by the test, so no scan happens.
import { expect, test } from 'claude-code/testing'

const ON = { options: { live_redaction: true } }
const PROMPT = 'a prompt long enough to be worth a scan'
const TRANSCRIPT = '/sessions/example.jsonl'
const TYPED = { text: PROMPT, wait: false, origin: { kind: 'composer' } } as const

function filterRan(exitCode: number, stderr = '') {
  return { exitCode, stdout: '', stderr, isStdoutTruncated: false, isStderrTruncated: false }
}

// Answers the engine's side of a prompt, and collects the lines shown to the user.
function session(on: any, filter: (e: any) => unknown, transcriptPath: string | undefined = TRANSCRIPT) {
  const shown: string[] = []
  on('session.info', () => ({ value: { transcriptPath } }))
  on('process.run', (_: unknown, e: any) => ({ value: filter(e) }))
  on('ui.log', (_: unknown, e: any) => {
    if (e.to !== 'debug') shown.push(e.text)
    return { value: undefined }
  })
  on('prompt.submit', (_: unknown, e: any) => ({ text: e.text }))
  return shown
}

test('a filter that cannot run lets the text through and says so once', ON, async ($, on) => {
  const shown = session(on, () => filterRan(1, 'python3: cannot run'))

  const first = await $.prompt.submit(TYPED)
  await $.prompt.submit(TYPED)

  expect(first.text).toBe(PROMPT)
  expect(shown.length).toBe(1)
  expect(shown[0]).toContain('letting text through unredacted')
  expect(shown[0]).toContain('python3 exited 1')
})

test('the notice gives scrubscript\'s own reason when it has one', ON, async ($, on) => {
  const reason = 'scrubscript is not redacting until you set up backups.'
  const shown = session(on, () => filterRan(4, `${reason}\n`))

  await $.prompt.submit(TYPED)

  expect(shown.length).toBe(1)
  expect(shown[0]).toContain(reason)
  expect(shown[0]).not.toContain('still runs')
})

test('a second cause gets a notice of its own', ON, async ($, on) => {
  let exitCode = 1
  const shown = session(on, () => filterRan(exitCode))

  await $.prompt.submit(TYPED)
  exitCode = 2
  await $.prompt.submit(TYPED)

  expect(shown.length).toBe(2)
})

test('each of scrubscript\'s reasons gets a notice of its own', ON, async ($, on) => {
  let reason = 'scrubscript is not redacting until you set up backups.'
  const shown = session(on, () => filterRan(4, reason))

  await $.prompt.submit(TYPED)
  await $.prompt.submit(TYPED)
  reason = 'scrubscript: the backup could not be made, so nothing is replaced: no space left'
  await $.prompt.submit(TYPED)

  expect(shown.length).toBe(2)
  expect(shown[1]).toContain('no space left')
})

test('a filter that never starts is reported too', ON, async ($, on) => {
  const shown = session(on, () => {
    throw new Error('spawn python3 ENOENT')
  })

  const sent = await $.prompt.submit(TYPED)

  expect(sent.text).toBe(PROMPT)
  expect(shown.length).toBe(1)
})

test('a session with no transcript is reported, since nothing can be backed up', ON, async ($, on) => {
  const shown = session(on, () => filterRan(0), '')

  await $.prompt.submit(TYPED)

  expect(shown.length).toBe(1)
  expect(shown[0]).toContain('no transcript')
})

test('a filter that ran says nothing', ON, async ($, on) => {
  const shown = session(on, () => ({ ...filterRan(0), stdout: 'the text, redacted' }))

  const sent = await $.prompt.submit(TYPED)

  expect(sent.text).toBe('the text, redacted')
  expect(shown.length).toBe(0)
})

test('a tool\'s saved output that cannot be read is reported', ON, async ($, on) => {
  // The tool's record has nothing to replace, so the filter gives it back as it came.
  const shown = session(on, e => ({ ...filterRan(0), stdout: e.init.stdin }))
  on('fs.read', () => {
    throw new Error('the answer would be over 4 MiB')
  })
  on('tool.call', () => ({ result: { persistedOutputPath: '/sessions/example/tool-results/long.txt' } }))

  await $.tool.call({ tool: 'Bash', command: 'cat long.txt' })

  expect(shown.length).toBe(1)
  expect(shown[0]).toContain('saved in a file of its own')
})
