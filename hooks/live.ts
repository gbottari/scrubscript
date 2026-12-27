import type { Register } from 'claude-code'

// The ways text a session did not write comes into its transcript. The model's own
// words are left out: it can repeat a secret only after one of these let it in.
const DOORS = new Set(['prompt', 'command', 'tool-result', 'tool-message', 'delivery', 'attachment', 'hook-context', 'queue'])
// Shorter text is not worth a scan: the shortest key shapes are longer.
const SHORTEST = 16

// The filter's exit status when scrubscript itself declines to replace anything; its
// standard error then says why, and how to fix it. NOT_REDACTING in scrubscript.py.
const NOT_REDACTING = 4
const TIMEOUT_MS = 20000
const SCRUB_STAYS = 'The scrub when the session ends still runs.'
// The causes already told to the user, in this load of the module.
const told = new Set<string>()
// The markers the filter issued in this load of the module, by id, each with the rules
// that found what it replaced; and those the model has been told about.
const issued = new Map<string, string[]>()
const noted = new Set<string>()
// Past this many, the note to the model counts the rest.
const LISTED = 5

// The filter names on standard error the markers it left, a line {"issued": {id: [rule, ...]}}
// each, so standard error cut short loses only the last.
function remember(stderr: string): void {
  for (const line of stderr.split('\n')) {
    try {
      const said = JSON.parse(line)
      for (const [id, rules] of Object.entries(said?.issued ?? {})) issued.set(id, rules as string[])
    } catch {
      // A line of another kind.
    }
  }
}

// The ids of the markers in text that this session issued, each once.
function issuedIn(text: string): string[] {
  return [...new Set((text.match(MARKER) ?? []).map(mark => mark.slice('[redacted:'.length, -1)))].filter(id => issued.has(id))
}

// What the model is told the first time it is shown markers: what they are, and that
// using one in the value's place sends a placeholder on. The judgment is left to it.
// Markers are named by bare id: a whole marker here would be one more place a restore
// writes the value into. The model is not told to ask for the value, because a user who
// pastes it alone, without the text a rule keys on, can get it past redaction. No word
// a rule keys on (secret, key, token, ...) may stand before an id, or the scrub takes the id.
function note(ids: string[]): string {
  const listed = ids.slice(0, LISTED).map(id => `${id} (${issued.get(id)?.join(', ') || 'rule unknown'})`)
  const more = ids.length > LISTED ? `, and ${ids.length - LISTED} more` : ''
  return `scrubscript replaced ${ids.length === 1 ? 'a value' : `${ids.length} values`} in this text with redaction markers. ` +
    `The markers by id, each with the gitleaks rule that matched what it replaced: ${listed.join(', ')}${more}. ` +
    'A marker is a placeholder, not the value: sent to a tool, a file or another system in its place, it arrives as the placeholder. ' +
    'If the work needs the value, ask the user to run that step themselves or to say where the value is kept, such as an environment variable, ' +
    'rather than paste it into the conversation. A rule can mistake an identifier for a secret, such as an id after "key:"; the user can confirm which it is.'
}

// The note for the markers in text the model has not been told about yet, or undefined.
// Only the ids the note lists count as told, so those past LISTED are named when next seen.
function noteFor(text: string): string | undefined {
  const fresh = issuedIn(text).filter(id => !noted.has(id))
  if (!fresh.length) return undefined
  for (const id of fresh.slice(0, LISTED)) noted.add(id)
  return note(fresh)
}

// Says, once per cause, that text went on unredacted. The option still reads on, so
// nothing else tells the user that this session is not protected. The line is drawn
// in the transcript under the plugin's name and is not sent to the model. What the
// filter printed may quote the text it was given, so it goes to the debug log alone.
function warn($: any, cause: string, why: string, printed = ''): void {
  if (told.has(cause)) return
  told.add(cause)
  try {
    $.ui.log(`Live redaction is letting text through unredacted (said once). ${why}`)
    if (printed) $.ui.log(`scrubscript --filter, ${cause}: ${printed.slice(0, 2000)}`, { to: 'debug' })
  } catch {
    // A Claude Code with nowhere to write the line.
  }
}

// Text that cannot be scanned goes on as it was: the scrub when the session ends is the layer behind.
// So does text whose redaction cannot be backed up: with no backup key, no age, or no
// transcript to file the backup with, scrubscript replaces nothing. warn tells the user of each.
async function redact($: any, text: string, isJson = false): Promise<string> {
  if (text.length < SHORTEST) return text
  const doctor = `To see why, run \`python3 ${$.plugin.root}/scrubscript.py --doctor\`.`
  // A Claude Code older than 2.1.326 has no session.info. The loader refuses a module
  // that reads $.session.info without calling it, so the call's failure is the test.
  let transcriptPath: string | undefined
  try {
    ({ transcriptPath } = await $.session.info())
  } catch {
    warn($, 'no session.info', `Live redaction needs Claude Code 2.1.326 or later: this one does not tell it where the session's transcript is. ${SCRUB_STAYS}`)
    return text
  }
  try {
    if (!transcriptPath) {
      warn($, 'no transcript', 'This session saves no transcript to file a backup with, and nothing is replaced without a backup.')
      return text
    }
    // The default cwd is the session's folder, and nothing starts there once a tool call has deleted it.
    const ran = await $.process.run(['python3', `${$.plugin.root}/scrubscript.py`, '--filter', '--live', transcriptPath, ...(isJson ? ['--json'] : [])],
      { cwd: $.plugin.root, stdin: text, timeoutMs: TIMEOUT_MS })
    if (ran.exitCode === 0 && !ran.isStdoutTruncated) {
      remember(ran.stderr)
      return ran.stdout
    }
    // Each of scrubscript's reasons opens with words of its own, and any path or error in it comes later.
    if (ran.exitCode === NOT_REDACTING && ran.stderr.trim()) warn($, `not redacting: ${ran.stderr.trim().slice(0, 60)}`, ran.stderr.trim().slice(0, 1000))
    else if (ran.exitCode !== 0) warn($, `exit ${ran.exitCode}`, `The scan failed: python3 exited ${ran.exitCode}. ${SCRUB_STAYS} ${doctor}`, ran.stderr)
    else warn($, 'too long', `The scan of one piece of text printed over 4 MiB, more than can be read back. ${SCRUB_STAYS}`)
    return text
  } catch {
    warn($, 'not run', `The scan did not start, or did not finish in ${TIMEOUT_MS / 1000} seconds. The scrub when the session ends needs the same python3, so it may not run either. ${doctor}`)
    return text
  }
}

// What live redaction leaves where a secret stood. MARKER in scrubscript.py.
const MARKER = /\[redacted:[0-9a-f]{12}\]/g

function count(marks: string[], mark: string): number {
  return marks.filter(m => m === mark).length
}

// Why a write of this text over this file is refused, or undefined. Text the model
// read with a marker in it, written back whole, puts the marker where the file on
// disk holds the value, and the value is lost: the model was never shown it. So a
// marker may go into a file only as many times as the file already holds it, and a file
// that is there but cannot be read, as one over 4 MiB cannot, takes none. A new file
// loses nothing. A notebook cell is judged against the source of the cell it replaces,
// found by its id; a cell that cannot be found, or a notebook that cannot be parsed, is
// as unreadable as a file, and an inserted cell replaces nothing. The way out named to
// the model also serves a marker that is only an example in a document.
async function wouldLoseValue($: any, path: unknown, text: unknown, cellOf?: (raw: string) => string | undefined): Promise<string | undefined> {
  if (typeof path !== 'string' || typeof text !== 'string') return undefined
  const marks = text.match(MARKER)
  if (!marks) return undefined
  let onDisk: string | undefined
  try {
    onDisk = await $.fs.read(path)
  } catch {
    if (!await $.fs.exists(path).catch(() => true)) return undefined
  }
  const held = onDisk === undefined || !cellOf ? onDisk : cellOf(onDisk)
  const missing = held === undefined ? marks[0] : marks.find(mark => count(marks, mark) > count(held.match(MARKER) ?? [], mark))
  if (!missing) return undefined
  const risk = held === undefined
    ? `${path} could not be read to see whether it already holds that marker, so this write may put the marker where a secret is.`
    : `${path} does not hold it: if it stands for a secret read from that file, the secret is still on disk, and this write would put the marker in its place.`
  return `scrubscript refused this write. ${missing} is a redaction marker, not a value, and ${risk} ` +
    'Use Edit instead, with the marker left out of the old text: an Edit changes only the text it names, so it cannot take a secret out. Or ask the user to make the change.'
}

// The source of the cell with this id. By id alone, never by position: a cell picked
// otherwise than NotebookEdit picks it would let a marker over that cell's value.
function cellSource(raw: string, cellId: unknown): string | undefined {
  try {
    const cells = JSON.parse(raw).cells
    if (typeof cellId !== 'string' || !Array.isArray(cells)) return undefined
    const source = cells.find((c: any) => c?.id === cellId)?.source
    return Array.isArray(source) ? source.join('') : typeof source === 'string' ? source : undefined
  } catch {
    return undefined
  }
}

// Output too long for the transcript is saved whole in a file of its own, before any hook runs.
async function redactFile($: any, path: unknown): Promise<void> {
  if (typeof path !== 'string') return
  try {
    const text = await $.fs.read(path)
    const cleaned = await redact($, text)
    if (cleaned !== text) await $.fs.write(path, cleaned)
  } catch {
    warn($, 'saved output', `A tool's output saved in a file of its own could not be read or rewritten; one over 4 MiB cannot be. ${SCRUB_STAYS}`)
  }
}

// The block with the note added to its own text, where the model reads it beside the markers.
function withNote(block: any, said: string): any {
  if (block.type === 'text') return { ...block, text: `${block.text}\n\n${said}` }
  if (typeof block.content === 'string') return { ...block, content: `${block.content}\n\n${said}` }
  return { ...block, content: [...block.content, { type: 'text', text: said }] }
}

// Logs a tool call that carries a marker this session issued, so how often the model
// sends one on can be counted. The call goes ahead: what it means is the model's to judge.
async function logSent($: any, e: any): Promise<void> {
  if (!issued.size) return
  const ids = issuedIn(JSON.stringify(e))
  if (!ids.length) return
  try {
    const { transcriptPath } = await $.session.info()
    await $.process.run(['python3', `${$.plugin.root}/scrubscript.py`, '--marker-sent', String(e.tool), '--live', transcriptPath ?? '', ...ids],
      { cwd: $.plugin.root, timeoutMs: TIMEOUT_MS })
  } catch {
    // A log line is not worth failing the call over.
  }
}

async function redactBlock($: any, block: any): Promise<any> {
  if (block?.type === 'text') return { ...block, text: await redact($, block.text) }
  if (block?.type !== 'tool_result') return block
  if (typeof block.content === 'string') return { ...block, content: await redact($, block.content) }
  if (!Array.isArray(block.content)) return block
  const content = []
  for (const inner of block.content) content.push(await redactBlock($, inner))
  return { ...block, content }
}

export const register: Register = (on, options) => {
  // Whatever the option says: the markers a session was shown outlive its being turned off.
  // An Edit needs no such guard, because its old text must match the disk, so it cannot
  // take out a value the model never read.
  on('tool.call', { tool: 'Write' }, async ($, e: any, next) => {
    const refusal = await wouldLoseValue($, e.file_path, e.content)
    return refusal ? { deny: refusal } : next(e)
  })
  on('tool.call', { tool: 'NotebookEdit' }, async ($, e: any, next) => {
    const refusal = e.edit_mode === 'insert' ? undefined : await wouldLoseValue($, e.notebook_path, e.new_source, raw => cellSource(raw, e.cell_id))
    return refusal ? { deny: refusal } : next(e)
  })
  const live = options.live_redaction === true

  // A transcript line keeps a tool's result twice: as the text the model reads, which
  // session.append rewrites, and as the tool's own record, which only this reaches.
  on('tool.call', async ($, e: any, next) => {
    const ran: any = await next(e)
    // A refused call sent nothing on; one that ran, failed or not, did.
    if (ran.deny === undefined) await logSent($, e)
    if (!live || ran.deny !== undefined) return ran
    if (ran.isError === true) {
      // A failed call's record is its error text, and only a refusal replaces that.
      const said = typeof ran.text === 'string' ? await redact($, ran.text) : ran.text
      return said === ran.text ? ran : { deny: said }
    }
    await redactFile($, ran.result?.persistedOutputPath)
    const record = JSON.stringify(ran.result)
    const cleaned = await redact($, record, true)
    return cleaned === record ? ran : { result: JSON.parse(cleaned), context: ran.context }
  })

  // A new session in the same load of the module, as after /clear, issued none of them.
  on('session.end', async ($, e, next) => {
    issued.clear()
    noted.clear()
    return next(e)
  })

  if (!live) return

  on('prompt.submit', async ($, e, next) => {
    // A slash command's line is not rewritten by the engine, which would say so on every use.
    if (e.command) return next(e)
    const text = await redact($, e.text)
    const said = noteFor(text)
    return next({ ...e, text, ...(said ? { context: [...(e.context ?? []), said] } : {}) })
  })

  // A file the prompt mentions comes in here too. What the model reads of it is rewritten
  // here; the record of the file beside that is not. When a secret was replaced, Claude Code
  // 2.1.333 and later stores that record's content empty, and 2.1.326 to 2.1.332 stores it
  // as it came, for the scrub when the session ends.
  on('session.append', async ($, e, next) => {
    if (!DOORS.has(e.door)) return next(e)
    const content = []
    for (const block of e.message.content) {
      const cleaned = await redactBlock($, block)
      const said = cleaned?.type === 'text' || cleaned?.type === 'tool_result' ? noteFor(JSON.stringify(cleaned)) : undefined
      content.push(said ? withNote(cleaned, said) : cleaned)
    }
    return next({ ...e, message: { ...e.message, content } })
  })
}
