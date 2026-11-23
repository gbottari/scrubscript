import type { Register } from 'claude-code'

// The ways text a session did not write comes into its transcript. The model's own
// words are left out: it can repeat a secret only after one of these let it in.
const DOORS = new Set(['prompt', 'command', 'tool-result', 'tool-message', 'delivery', 'attachment', 'hook-context', 'queue'])
// Shorter text is not worth a scan: the shortest key shapes are longer.
const SHORTEST = 16

// Text that cannot be scanned goes on as it was: the scrub when the session ends is the layer behind.
// So does text whose redaction cannot be backed up: with no backup key, no age, or no
// transcript to file the backup with, scrubscript replaces nothing, and the
// session-start notice says why.
async function redact($: any, text: string, isJson = false): Promise<string> {
  if (text.length < SHORTEST) return text
  try {
    const { transcriptPath } = await $.session.info()
    if (!transcriptPath) return text
    const ran = await $.process.run(['python3', `${$.plugin.root}/scrubscript.py`, '--filter', '--live', transcriptPath, ...(isJson ? ['--json'] : [])],
      { stdin: text, timeoutMs: 20000 })
    return ran.exitCode === 0 && !ran.isStdoutTruncated ? ran.stdout : text
  } catch {
    return text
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
    // Left for the scrub when the session ends.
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
