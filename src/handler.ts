/**
 * Tool-call handling and the defense layer, kept free of process-level side
 * effects (env checks, stdio) so it can be tested directly.
 */

import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js'
import { scanOutput } from 'prompt-defense-audit'
import type { MispClient } from './misp-client.js'
import { dispatchTool } from './tools.js'

type Threat = ReturnType<typeof scanOutput>['threats'][number]

export interface ToolResult {
  [key: string]: unknown
  content: Array<{ type: 'text'; text: string }>
  isError?: boolean
}

/** Every string in a value, including object keys. */
function collectStrings(value: unknown): string[] {
  const out: string[] = []
  const stack: unknown[] = [value]
  while (stack.length > 0) {
    const v = stack.pop()
    if (typeof v === 'string') out.push(v)
    else if (Array.isArray(v)) for (const x of v) stack.push(x)
    else if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) stack.push(k, x)
  }
  return out
}

/**
 * Scan both the serialized text and the raw strings. JSON escaping rewrites
 * quotes and newlines, which hides payloads from rules that expect them raw;
 * other rules match JSON structure and need the serialized form.
 */
function scanResult(result: unknown, text: string): Threat[] {
  const threats = [...scanOutput(text).threats]
  if (typeof result !== 'string') {
    const seen = new Set(threats.map((t) => t.id))
    for (const t of scanOutput(collectStrings(result).join('\n')).threats) {
      if (!seen.has(t.id)) threats.push(t)
    }
  }
  return threats
}

export async function handleToolCall(
  name: string,
  args: Record<string, unknown>,
  misp: MispClient,
  opts: { defenseDisabled: boolean },
): Promise<ToolResult> {
  let result: unknown
  try {
    result = await dispatchTool(name, args, misp)
  } catch (error) {
    if (error instanceof McpError) throw error
    // The message can quote the MISP response body, so it gets the same scan.
    const message = (error as Error).message
    const safe = opts.defenseDisabled || scanOutput(message).threats.length === 0
    throw new McpError(
      ErrorCode.InternalError,
      `MISP tool '${name}' failed: ${safe ? message : 'error text withheld by the defense layer'}`,
    )
  }

  // Serialize to text for transport
  const text = typeof result === 'string' ? result : JSON.stringify(result, null, 2)
  if (opts.defenseDisabled) return { content: [{ type: 'text', text }] }

  const threats = scanResult(result, text)
  if (threats.length === 0) return { content: [{ type: 'text', text }] }

  const highRisk = threats.filter((t) => t.severity === 'high' || t.severity === 'critical')
  if (highRisk.length > 0) {
    // Name the rules only. `match` and `context` quote the blocked content, and
    // returning them would deliver the payload the block is meant to stop.
    const rules = [...new Map(threats.map((t) => [t.id, { id: t.id, name: t.name, severity: t.severity }])).values()]
    return {
      content: [
        {
          type: 'text',
          text:
            `⚠️ Defense blocked: MISP response contained ${highRisk.length} high-risk pattern(s) ` +
            `(${[...new Set(highRisk.map((t) => t.name))].join(', ')}).\n\n` +
            `This may indicate adversarial seeding in MISP data. ` +
            `Inspect the raw record manually before forwarding to an LLM.\n\n` +
            `Rules matched (content withheld): ${JSON.stringify(rules, null, 2)}`,
        },
      ],
      isError: true,
    }
  }

  // Lower-risk: annotate but still return
  return {
    content: [
      {
        type: 'text',
        text: `[defense] ${threats.length} low-risk pattern(s) detected: ${threats.map((t) => t.name).join(', ')}\n\n${text}`,
      },
    ],
  }
}
