import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import {
  createSurakshaMcpServer,
  MCP_IMPLEMENTED_TOOL_NAMES,
  type McpImplementedToolName,
} from './mcpServer.ts';

export interface McpToolCallResult {
  toolName: string;
  transport: 'streamable_http' | 'in_process_mcp';
  status: 'ok' | 'error';
  data: unknown;
  durationMs: number;
  error?: string;
}

export interface McpConnectionStatus {
  mode: 'streamable_http' | 'in_process_mcp';
  externalServerUrl: string | null;
  status: 'connected' | 'unconfigured' | 'error';
  lastCheckedAt: string;
  availableTools: string[];
  detail: string;
}

let lastToolCheck: { at: string; status: 'connected' | 'error'; detail: string; tools: string[] } | null = null;

function sanitizeEndpointForDisplay(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    // Strip embedded credentials or query strings from diagnostics.
    return `${parsed.origin}${parsed.pathname}`;
  } catch {
    return '[invalid URL]';
  }
}

function sanitizeErrorMessage(err: unknown, fallback: string): string {
  const msg = err instanceof Error ? err.message : fallback;
  return msg
    .replace(/([?&]key=)[^&\s]+/gi, '$1[REDACTED]')
    .replace(/(Bearer\s+)[A-Za-z0-9._\-]+/gi, '$1[REDACTED]')
    .replace(/(https?:\/\/)[^/@\s]+@/gi, '$1[REDACTED]@');
}

function isImplementedToolName(name: string): name is McpImplementedToolName {
  return (MCP_IMPLEMENTED_TOOL_NAMES as readonly string[]).includes(name);
}

async function withTimeout<T>(promise: Promise<T>, timeoutMs: number, label: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error(label)), timeoutMs);
        timer.unref?.();
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function withInProcessClient<T>(fn: (client: Client) => Promise<T>): Promise<T> {
  const mcpServer = createSurakshaMcpServer();
  const client = new Client({ name: 'surakshanetra-backend-client', version: '1.0.0' });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();

  await mcpServer.connect(serverTransport);
  await client.connect(clientTransport);
  try {
    return await fn(client);
  } finally {
    await client.close().catch(() => {});
    await mcpServer.close().catch(() => {});
  }
}

async function withExternalHttpClient<T>(
  rawUrl: string,
  timeoutMs: number,
  fn: (client: Client) => Promise<T>
): Promise<T> {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('MCP_SERVER_URL must use http:// or https://.');
  }

  const client = new Client({ name: 'surakshanetra-backend-client', version: '1.0.0' });
  const transport = new StreamableHTTPClientTransport(parsed);

  try {
    await withTimeout(client.connect(transport), timeoutMs, 'MCP HTTP connect timeout');
    return await fn(client);
  } finally {
    try {
      await withTimeout(transport.terminateSession().catch(() => {}), 1500, 'MCP session close timeout').catch(() => {});
    } finally {
      await client.close().catch(() => {});
    }
  }
}

function parseToolResponse(res: unknown): { isError: boolean; data: unknown } {
  const obj = (typeof res === 'object' && res !== null ? res : {}) as { content?: unknown; isError?: unknown };
  const content = Array.isArray(obj.content) ? (obj.content as Array<{ type?: string; text?: string }>) : [];
  const firstText = content.find((c) => c.type === 'text')?.text;
  let data: unknown = res;
  if (firstText) {
    try {
      data = JSON.parse(firstText);
    } catch {
      data = { text: firstText };
    }
  }
  return { isError: obj.isError === true, data };
}

export async function callMcpTool(
  toolName: McpImplementedToolName,
  args: Record<string, unknown>,
  timeoutMs = 10000
): Promise<McpToolCallResult> {
  const started = Date.now();
  const externalUrl = process.env.MCP_SERVER_URL?.trim();
  const transportMode: 'streamable_http' | 'in_process_mcp' = externalUrl ? 'streamable_http' : 'in_process_mcp';

  if (!isImplementedToolName(toolName)) {
    return {
      toolName,
      transport: transportMode,
      status: 'error',
      data: null,
      durationMs: Date.now() - started,
      error: `Tool "${toolName}" is not implemented on the MCP server.`,
    };
  }

  if (externalUrl) {
    try {
      const res = await withExternalHttpClient(externalUrl, timeoutMs, (client) =>
        withTimeout(client.callTool({ name: toolName, arguments: args }), timeoutMs, 'MCP HTTP tool timeout')
      );
      const parsed = parseToolResponse(res);
      if (parsed.isError) {
        const errDetail =
          typeof parsed.data === 'object' && parsed.data !== null && 'error' in parsed.data
            ? String((parsed.data as { error: unknown }).error)
            : `Tool ${toolName} returned an error.`;
        lastToolCheck = { at: new Date().toISOString(), status: 'connected', detail: `Connected to external MCP; ${toolName} rejected input or returned error.`, tools: [...MCP_IMPLEMENTED_TOOL_NAMES] };
        return { toolName, transport: 'streamable_http', status: 'error', data: parsed.data, durationMs: Date.now() - started, error: errDetail };
      }
      lastToolCheck = { at: new Date().toISOString(), status: 'connected', detail: `Executed ${toolName} via external Streamable HTTP MCP.`, tools: [...MCP_IMPLEMENTED_TOOL_NAMES] };
      return { toolName, transport: 'streamable_http', status: 'ok', data: parsed.data, durationMs: Date.now() - started };
    } catch (err) {
      // Never silently fall back to in-process execution or report failure as success.
      const message = sanitizeErrorMessage(err, 'External MCP HTTP call failed.');
      lastToolCheck = { at: new Date().toISOString(), status: 'error', detail: message, tools: [] };
      return { toolName, transport: 'streamable_http', status: 'error', data: null, durationMs: Date.now() - started, error: message };
    }
  }

  // Real in-process official MCP SDK Client <-> Server transport when MCP_SERVER_URL is not configured.
  try {
    const res = await withInProcessClient((client) =>
      withTimeout(client.callTool({ name: toolName, arguments: args }), timeoutMs, 'MCP in-process tool timeout')
    );
    const parsed = parseToolResponse(res);
    if (parsed.isError) {
      const errDetail =
        typeof parsed.data === 'object' && parsed.data !== null && 'error' in parsed.data
          ? String((parsed.data as { error: unknown }).error)
          : `Tool ${toolName} returned an error.`;
      lastToolCheck = { at: new Date().toISOString(), status: 'connected', detail: `Verified official in-process MCP SDK; ${toolName} returned an error.`, tools: [...MCP_IMPLEMENTED_TOOL_NAMES] };
      return { toolName, transport: 'in_process_mcp', status: 'error', data: parsed.data, durationMs: Date.now() - started, error: errDetail };
    }
    lastToolCheck = { at: new Date().toISOString(), status: 'connected', detail: `Verified official MCP SDK execution for ${toolName}.`, tools: [...MCP_IMPLEMENTED_TOOL_NAMES] };
    return { toolName, transport: 'in_process_mcp', status: 'ok', data: parsed.data, durationMs: Date.now() - started };
  } catch (err) {
    const message = sanitizeErrorMessage(err, 'MCP in-process tool failed.');
    lastToolCheck = { at: new Date().toISOString(), status: 'error', detail: message, tools: [] };
    return { toolName, transport: 'in_process_mcp', status: 'error', data: null, durationMs: Date.now() - started, error: message };
  }
}

export async function getMcpStatus(timeoutMs = 5000): Promise<McpConnectionStatus> {
  const externalUrl = process.env.MCP_SERVER_URL?.trim() || null;
  if (externalUrl) {
    const safeUrl = sanitizeEndpointForDisplay(externalUrl);
    try {
      const list = await withExternalHttpClient(externalUrl, timeoutMs, (client) =>
        withTimeout(client.listTools(), timeoutMs, 'MCP HTTP listTools timeout')
      );
      const names = list.tools.map((t) => t.name);
      const detail = `Connected to external Streamable HTTP MCP endpoint (${safeUrl}).`;
      lastToolCheck = { at: new Date().toISOString(), status: 'connected', detail, tools: names };
      return {
        mode: 'streamable_http',
        externalServerUrl: safeUrl,
        status: 'connected',
        lastCheckedAt: lastToolCheck.at,
        availableTools: names,
        detail,
      };
    } catch (err) {
      const message = sanitizeErrorMessage(err, 'Failed to connect to external MCP endpoint.');
      lastToolCheck = { at: new Date().toISOString(), status: 'error', detail: message, tools: [] };
      return {
        mode: 'streamable_http',
        externalServerUrl: safeUrl,
        status: 'error',
        lastCheckedAt: lastToolCheck.at,
        availableTools: [],
        detail: `External MCP endpoint unreachable: ${message}`,
      };
    }
  }

  try {
    const list = await withInProcessClient((client) => client.listTools());
    const names = list.tools.map((t) => t.name);
    return {
      mode: 'in_process_mcp',
      externalServerUrl: null,
      status: 'connected',
      lastCheckedAt: new Date().toISOString(),
      availableTools: names,
      detail: 'Running official @modelcontextprotocol/sdk server/client in-process. Streamable HTTP MCP server is also mounted at /mcp.',
    };
  } catch (err) {
    return {
      mode: 'in_process_mcp',
      externalServerUrl: null,
      status: 'error',
      lastCheckedAt: new Date().toISOString(),
      availableTools: [],
      detail: sanitizeErrorMessage(err, 'Failed to initialize in-process MCP server.'),
    };
  }
}
