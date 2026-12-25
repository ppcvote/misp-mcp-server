#!/usr/bin/env node
/**
 * MISP MCP Server
 *
 * Exposes MISP (Malware Information Sharing Platform) REST API as MCP tools
 * for LLM agents. Built-in prompt injection defense via prompt-defense-audit.
 *
 * Why MISP needs an MCP server with defense built in:
 *   1. MISP holds operational threat intel (IOCs, threat actor profiles, attack patterns).
 *   2. An LLM querying MISP can leak sensitive intel if its prompt is manipulated.
 *   3. Adversaries may seed MISP attributes with injection payloads designed to hijack
 *      downstream LLM agents (an under-discussed threat in threat intel + AI).
 *
 * This server:
 *   - Wraps the MISP REST API (events, attributes, search, tags, feeds)
 *   - Runs every tool response and error through prompt-defense-audit's scanOutput()
 *   - Does not scan tool inputs and does not log calls
 *
 * Connect with Claude Desktop, Cursor, or any MCP client:
 *   {
 *     "mcpServers": {
 *       "misp": {
 *         "command": "npx",
 *         "args": ["-y", "github:ppcvote/misp-mcp-server"],
 *         "env": {
 *           "MISP_URL": "https://misp.your-org.example",
 *           "MISP_API_KEY": "your_key"
 *         }
 *       }
 *     }
 *   }
 *
 * @license MIT
 * @see https://github.com/ppcvote/misp-mcp-server
 * @see https://github.com/MISP/MISP/issues/10745
 */

import { Server } from '@modelcontextprotocol/sdk/server/index.js'
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js'
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from '@modelcontextprotocol/sdk/types.js'
import { handleToolCall } from './handler.js'
import { MispClient, parseTimeoutMs } from './misp-client.js'
import { TOOL_DEFINITIONS } from './tools.js'

const VERSION = '0.1.1'

// ---- Configuration via environment ----
const MISP_URL = process.env.MISP_URL
const MISP_API_KEY = process.env.MISP_API_KEY
const MISP_INSECURE_TLS = process.env.MISP_INSECURE_TLS === 'true'
const MISP_TIMEOUT_MS = parseTimeoutMs(process.env.MISP_TIMEOUT_MS)
const DEFENSE_DISABLED = process.env.PROMPT_DEFENSE_DISABLED === 'true'

if (!MISP_URL || !MISP_API_KEY) {
  process.stderr.write(
    `[misp-mcp-server] FATAL: MISP_URL and MISP_API_KEY environment variables are required.\n` +
      `  Set them in your MCP client config or shell environment.\n` +
      `  See: https://github.com/ppcvote/misp-mcp-server#environment-variables\n`,
  )
  process.exit(1)
}

const misp = new MispClient({
  baseUrl: MISP_URL,
  apiKey: MISP_API_KEY,
  insecureTls: MISP_INSECURE_TLS,
  timeoutMs: MISP_TIMEOUT_MS,
})

// ---- MCP server setup ----
const server = new Server(
  {
    name: 'misp-mcp-server',
    version: VERSION,
  },
  {
    capabilities: { tools: {} },
    instructions:
      'MISP threat-intel MCP server with prompt-injection defense. ' +
      'All MISP responses are scanned for adversarial payloads before being returned. ' +
      'Set PROMPT_DEFENSE_DISABLED=true to opt out (not recommended).',
  },
)

server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: TOOL_DEFINITIONS,
}))

server.setRequestHandler(CallToolRequestSchema, async (request) =>
  handleToolCall(request.params.name, request.params.arguments ?? {}, misp, {
    defenseDisabled: DEFENSE_DISABLED,
  }),
)

// ---- Boot ----
async function main() {
  const transport = new StdioServerTransport()
  await server.connect(transport)
  process.stderr.write(`[misp-mcp-server] v${VERSION} ready — MISP=${MISP_URL} defense=${!DEFENSE_DISABLED}\n`)
}

main().catch((err) => {
  process.stderr.write(`[misp-mcp-server] fatal: ${err}\n`)
  process.exit(1)
})
