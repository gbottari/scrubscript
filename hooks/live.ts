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
  try {
    const { transcriptPath } = await $.session.info()
    if (!transcriptPath) {
      warn($, 'no transcript', 'This session saves no transcript to file a backup with, and nothing is replaced without a backup.')
      return text
    }
    const ran = await $.process.run(['python3', `${$.plugin.root}/scrubscript.py`, '--filter', '--live', transcriptPath, ...(isJson ? ['--json'] : [])],
      { stdin: text, timeoutMs: TIMEOUT_MS })
    if (ran.exitCode === 0 && !ran.isStdoutTruncated) return ran.stdout
    // Each of scrubscript's reasons opens with words of its own, and any path or error in it comes later.
    if (ran.exitCode === NOT_REDACTING && ran.stderr.trim()) warn($, `not redacting: ${ran.stderr.trim().slice(0, 60)}`, ran.stderr.trim().slice(0, 1000))
    else if (ran.exitCode !== 0) warn($, `exit ${ran.exitCode}`, `The scan failed: python3 exited ${ran.exitCode}. ${SCRUB_STAYS} ${doctor}`, ran.stderr)
    else warn($, 'too long', `The scan of one piece of text printed over 4 MiB, more than can be read back. ${SCRUB_STAYS}`)
    return text
  } catch {
    warn($, 'not run', `The scan did not start, or did not finish in ${TIMEOUT_MS / 1000} seconds. ${SCRUB_STAYS} ${doctor}`)
    return text
  }
}

// What live redaction leaves where a secret stood. MARKER in scrubscript.py.
const MARKER = /\[redacted:[0-9a-f]{12}\]/g

// Why a write of this text over this file is refused, or undefined. Text the model
// read with a marker in it, written back whole, puts the marker where the file on
// disk holds the value, and the value is lost: the model was never shown it. So a
// marker may go into a file only where the file already holds that marker, and a file
// that is there but cannot be read, as one over 4 MiB cannot, takes none. A new file
// loses nothing. The way out named to the model also serves a marker that is only an
// example in a document.
async function wouldLoseValue($: any, path: unknown, text: unknown): Promise<string | undefined> {
  if (typeof path !== 'string' || typeof text !== 'string') return undefined
  const marks = text.match(MARKER)
  if (!marks) return undefined
  let onDisk: string | undefined
  try {
    onDisk = await $.fs.read(path)
  } catch {
    if (!await $.fs.exists(path).catch(() => true)) return undefined
  }
  const held = onDisk
  const missing = held === undefined ? marks[0] : marks.find(mark => !held.includes(mark))
  if (!missing) return undefined
  const risk = held === undefined
    ? `${path} could not be read to see whether it already holds that marker, so this write may put the marker where a secret is.`
    : `${path} does not hold it: if it stands for a secret read from that file, the secret is still on disk, and this write would put the marker in its place.`
  return `scrubscript refused this write. ${missing} is a redaction marker, not a value, and ${risk} ` +
    'Use Edit instead, with the marker left out of the old text: an Edit changes only the text it names, so it cannot take a secret out. Or ask the user to make the change.'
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
    const refusal = await wouldLoseValue($, e.notebook_path, e.new_source)
    return refusal ? { deny: refusal } : next(e)
  })

  if (options.live_redaction !== true) return

  on('prompt.submit', async ($, e, next) =>
    // A slash command's line is not rewritten by the engine, which would say so on every use.
    e.command ? next(e) : next({ ...e, text: await redact($, e.text) }))

  // A file the prompt mentions comes in here too. What the model reads of it is
  // rewritten; the record of the file beside that is stored as it came, whatever a mod does.
  on('session.append', async ($, e, next) => {
    if (!DOORS.has(e.door)) return next(e)
    const content = []
    for (const block of e.message.content) content.push(await redactBlock($, block))
    return next({ ...e, message: { ...e.message, content } })
  })

  // A transcript line keeps a tool's result twice: as the text the model reads, which
  // session.append rewrites, and as the tool's own record, which only this reaches.
  on('tool.call', async ($, e, next) => {
    const ran: any = await next(e)
    if (ran.deny !== undefined) return ran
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
}
