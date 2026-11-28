// Minimal client for Concordium's hosted Agent Registry MCP server (JSON-RPC over HTTP).
// The server holds no keys: every build_* tool returns an unsigned payload that we sign locally.

export const MCP_URL = "https://agent-registry-mcp.concordium.com/mcp";

export class McpError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "McpError";
  }
}

export async function callTool(name: string, args: Record<string, unknown>): Promise<unknown> {
  let res: Response;
  try {
    res = await fetch(MCP_URL, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }),
      signal: AbortSignal.timeout(30000),
    });
  } catch (e) {
    throw new McpError(`MCP ${name} unreachable: ${(e as Error).message}`);
  }
  if (!res.ok) throw new McpError(`MCP ${name} HTTP ${res.status}`);
  const body = (await res.json()) as { error?: { message?: string }; result?: { isError?: boolean; content?: Array<{ text?: string }> } };
  if (body.error) throw new McpError(`MCP ${name}: ${body.error.message ?? "error"}`);
  const text = body.result?.content?.[0]?.text;
  if (typeof text !== "string") throw new McpError(`MCP ${name}: empty result`);
  if (body.result?.isError === true) throw new McpError(`MCP ${name}: ${text}`);
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new McpError(`MCP ${name}: result is not JSON`);
  }
}
