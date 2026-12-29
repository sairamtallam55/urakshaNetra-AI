import express, { type NextFunction, type Request, type Response, Router } from 'express';
import { randomUUID } from 'node:crypto';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { isInitializeRequest } from '@modelcontextprotocol/sdk/types.js';
import {
  createSurakshaMcpServer,
  MCP_APPROVED_TOOLS,
  MCP_IMPLEMENTED_TOOL_NAMES,
  MCP_SERVER_NAME,
  MCP_SERVER_VERSION,
} from './mcpServer.ts';
import { isGeminiConfigured } from '../gemini.ts';
import { isSafeBrowsingConfigured, isVirusTotalConfigured } from '../tools/threatIntel.ts';

interface McpSessionEntry {
  server: McpServer;
  transport: StreamableHTTPServerTransport;
  createdAt: number;
  lastActivityAt: number;
}

const MAX_ACTIVE_SESSIONS = 100;
const SESSION_IDLE_TTL_MS = 30 * 60 * 1000;
const CLEANUP_INTERVAL_MS = 5 * 60 * 1000;

const sessions = new Map<string, McpSessionEntry>();
let lastInitError: string | null = null;
let cleanupTimer: NodeJS.Timeout | null = null;

function ensureCleanupTimer(): void {
  if (cleanupTimer) return;
  cleanupTimer = setInterval(() => {
    const now = Date.now();
    for (const [id, entry] of sessions.entries()) {
      if (now - entry.lastActivityAt > SESSION_IDLE_TTL_MS) {
        void closeSession(id);
      }
    }
  }, CLEANUP_INTERVAL_MS);
  // Prevent timer from keeping Node alive during graceful shutdown or tests.
  cleanupTimer.unref();
}

async function closeSession(sessionId: string): Promise<void> {
  const entry = sessions.get(sessionId);
  if (!entry) return;
  sessions.delete(sessionId);
  try {
    await entry.transport.close();
  } catch {
    // ignore transport close error during cleanup
  }
  try {
    await entry.server.close();
  } catch {
    // ignore server close error during cleanup
  }
}

export async function closeAllMcpSessions(): Promise<void> {
  if (cleanupTimer) {
    clearInterval(cleanupTimer);
    cleanupTimer = null;
  }
  const ids = Array.from(sessions.keys());
  await Promise.all(ids.map((id) => closeSession(id)));
}

function getAllowedOrigins(): Set<string> {
  const allowed = new Set<string>();
  const envOrigins = process.env.MCP_ALLOWED_ORIGINS?.trim();
  if (envOrigins) {
    for (const raw of envOrigins.split(',')) {
      const trimmed = raw.trim();
      if (!trimmed) continue;
      try {
        allowed.add(new URL(trimmed).origin);
      } catch {
        // ignore malformed entries
      }
    }
  }
  const appUrl = process.env.APP_URL?.trim();
  if (appUrl) {
    try {
      allowed.add(new URL(appUrl).origin);
    } catch {
      // ignore malformed APP_URL
    }
  }
  return allowed;
}

function isOriginAllowed(origin: string, req: Request): boolean {
  try {
    const parsed = new URL(origin);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;

    // Allow same-origin requests matching the incoming Host header.
    const host = (req.headers['x-forwarded-host'] ?? req.headers.host ?? '')
      .toString()
      .split(',')[0]
      .trim();
    if (host && parsed.host === host) return true;

    const allowed = getAllowedOrigins();
    if (allowed.has(parsed.origin)) return true;

    // Allow localhost origins during local development.
    if (
      process.env.NODE_ENV !== 'production' &&
      (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1')
    ) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

function mcpCorsMiddleware(req: Request, res: Response, next: NextFunction): void {
  const originHeader = req.headers.origin;
  if (!originHeader || typeof originHeader !== 'string') {
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
    next();
    return;
  }

  if (!isOriginAllowed(originHeader, req)) {
    res.status(403).json({
      jsonrpc: '2.0',
      error: { code: -32000, message: 'Cross-origin request rejected by MCP CORS policy.' },
      id: null,
    });
    return;
  }

  res.setHeader('Access-Control-Allow-Origin', originHeader);
  res.setHeader('Vary', 'Origin');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Accept, Mcp-Session-Id, Last-Event-ID, Authorization');
  res.setHeader('Access-Control-Expose-Headers', 'Mcp-Session-Id');
  res.setHeader('Access-Control-Max-Age', '600');

  if (req.method === 'OPTIONS') {
    res.status(204).end();
    return;
  }
  next();
}

function sendJsonRpcError(res: Response, status: number, code: number, message: string): void {
  if (res.headersSent) return;
  res.status(status).json({
    jsonrpc: '2.0',
    error: { code, message },
    id: null,
  });
}

function readSessionId(req: Request): string | undefined {
  const raw = req.headers['mcp-session-id'];
  if (typeof raw === 'string' && raw.trim().length > 0 && raw.trim().length <= 128) {
    return raw.trim();
  }
  return undefined;
}

export function createMcpHttpRouter(): Router {
  const router = Router();
  ensureCleanupTimer();

  router.use(mcpCorsMiddleware);

  // Safe health & diagnostics endpoint (never returns secrets or env values).
  router.get('/health', (_req: Request, res: Response) => {
    try {
      const unavailableTools = MCP_APPROVED_TOOLS.filter((t) => !t.implemented).map((t) => t.name);
      res.status(lastInitError ? 503 : 200).json({
        status: lastInitError ? 'degraded' : 'ok',
        serverName: MCP_SERVER_NAME,
        serverVersion: MCP_SERVER_VERSION,
        transport: 'streamable_http',
        endpoint: '/mcp',
        sessionMode: 'stateful',
        activeSessions: sessions.size,
        availableTools: [...MCP_IMPLEMENTED_TOOL_NAMES],
        unavailableTools,
        integrations: {
          geminiConfigured: isGeminiConfigured(),
          safeBrowsingConfigured: isSafeBrowsingConfigured(),
          virusTotalConfigured: isVirusTotalConfigured(),
        },
        ...(lastInitError ? { lastError: lastInitError } : {}),
        checkedAt: new Date().toISOString(),
      });
    } catch {
      res.status(503).json({
        status: 'error',
        serverName: MCP_SERVER_NAME,
        serverVersion: MCP_SERVER_VERSION,
        transport: 'streamable_http',
        error: 'Unable to report MCP server health.',
        checkedAt: new Date().toISOString(),
      });
    }
  });

  // Strict 1 MiB body limit for MCP JSON-RPC requests.
  router.use(express.json({ limit: '1mb' }));

  // Handle JSON parse / payload-too-large errors safely.
  router.use((err: unknown, _req: Request, res: Response, next: NextFunction) => {
    if (!err) {
      next();
      return;
    }
    const e = err as { status?: number; type?: string };
    if (e.type === 'entity.too.large' || e.status === 413) {
      sendJsonRpcError(res, 413, -32000, 'MCP request payload exceeds 1 MB limit.');
      return;
    }
    if (err instanceof SyntaxError && e.status === 400) {
      sendJsonRpcError(res, 400, -32700, 'Invalid JSON in MCP request body.');
      return;
    }
    sendJsonRpcError(res, 400, -32600, 'Invalid MCP request.');
  });

  router.post('/', async (req: Request, res: Response) => {
    try {
      const sessionId = readSessionId(req);

      if (sessionId) {
        const entry = sessions.get(sessionId);
        if (!entry) {
          sendJsonRpcError(res, 404, -32001, 'MCP session not found or expired.');
          return;
        }
        entry.lastActivityAt = Date.now();
        await entry.transport.handleRequest(req, res, req.body);
        return;
      }

      if (!isInitializeRequest(req.body)) {
        sendJsonRpcError(res, 400, -32000, 'Bad Request: missing Mcp-Session-Id header for non-initialization request.');
        return;
      }

      if (sessions.size >= MAX_ACTIVE_SESSIONS) {
        sendJsonRpcError(res, 503, -32000, 'MCP server session limit reached. Please retry shortly.');
        return;
      }

      const mcpServer = createSurakshaMcpServer();
      let createdSessionId: string | null = null;

      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: () => randomUUID(),
        onsessioninitialized: (sid) => {
          createdSessionId = sid;
          sessions.set(sid, {
            server: mcpServer,
            transport,
            createdAt: Date.now(),
            lastActivityAt: Date.now(),
          });
          lastInitError = null;
        },
        onsessionclosed: async (sid) => {
          await closeSession(sid);
        },
      });

      transport.onclose = () => {
        if (createdSessionId) {
          sessions.delete(createdSessionId);
          void mcpServer.close().catch(() => {});
        }
      };

      await mcpServer.connect(transport);
      try {
        await transport.handleRequest(req, res, req.body);
      } catch (err) {
        if (createdSessionId) {
          await closeSession(createdSessionId);
        } else {
          await transport.close().catch(() => {});
          await mcpServer.close().catch(() => {});
        }
        throw err;
      }
    } catch (err) {
      lastInitError = err instanceof Error ? err.message : 'MCP request handling failed.';
      console.error('MCP POST error:', lastInitError);
      sendJsonRpcError(res, 500, -32603, 'Internal MCP server error.');
    }
  });

  router.get('/', async (req: Request, res: Response) => {
    try {
      const sessionId = readSessionId(req);
      if (!sessionId) {
        sendJsonRpcError(res, 400, -32000, 'Bad Request: Mcp-Session-Id header is required for GET SSE stream.');
        return;
      }
      const entry = sessions.get(sessionId);
      if (!entry) {
        sendJsonRpcError(res, 404, -32001, 'MCP session not found or expired.');
        return;
      }
      entry.lastActivityAt = Date.now();
      await entry.transport.handleRequest(req, res);
    } catch (err) {
      console.error('MCP GET error:', err instanceof Error ? err.message : 'unknown');
      sendJsonRpcError(res, 500, -32603, 'Internal MCP server error.');
    }
  });

  router.delete('/', async (req: Request, res: Response) => {
    try {
      const sessionId = readSessionId(req);
      if (!sessionId) {
        sendJsonRpcError(res, 400, -32000, 'Bad Request: Mcp-Session-Id header is required to close a session.');
        return;
      }
      const entry = sessions.get(sessionId);
      if (!entry) {
        sendJsonRpcError(res, 404, -32001, 'MCP session not found or expired.');
        return;
      }
      await entry.transport.handleRequest(req, res);
      await closeSession(sessionId);
    } catch (err) {
      console.error('MCP DELETE error:', err instanceof Error ? err.message : 'unknown');
      sendJsonRpcError(res, 500, -32603, 'Internal MCP server error.');
    }
  });

  // Safe JSON 404 for unknown /mcp/* subpaths (prevents SPA fallback).
  router.use((_req: Request, res: Response) => {
    res.status(404).json({ error: 'MCP endpoint not found.' });
  });

  return router;
}
