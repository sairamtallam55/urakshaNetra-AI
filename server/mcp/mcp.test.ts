import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import type { Server } from 'node:http';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import {
  createSurakshaMcpServer,
  MCP_APPROVED_TOOLS,
  MCP_IMPLEMENTED_TOOL_NAMES,
} from './mcpServer.ts';
import { closeAllMcpSessions, createMcpHttpRouter } from './httpRouter.ts';
import { callMcpTool, getMcpStatus } from './mcpClient.ts';
import apiRouter from '../routes/api.ts';

describe('SurakshaNetra MCP Server & Streamable HTTP Transport', () => {
  let httpServer: Server;
  let baseUrl = '';
  const origEnv: Record<string, string | undefined> = {};

  before(async () => {
    for (const key of ['MCP_SERVER_URL', 'GOOGLE_SAFE_BROWSING_API_KEY', 'VIRUSTOTAL_API_KEY', 'MCP_ALLOWED_ORIGINS']) {
      origEnv[key] = process.env[key];
      delete process.env[key];
    }

    const app = express();
    app.use('/mcp', createMcpHttpRouter());
    app.use(express.json({ limit: '1mb' }));
    app.use('/api', apiRouter);

    await new Promise<void>((resolve) => {
      httpServer = app.listen(0, '127.0.0.1', () => resolve());
    });
    const addr = httpServer.address();
    assert.ok(addr && typeof addr === 'object');
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  after(async () => {
    for (const [key, val] of Object.entries(origEnv)) {
      if (val === undefined) delete process.env[key];
      else process.env[key] = val;
    }
    await closeAllMcpSessions();
    await new Promise<void>((resolve) => httpServer.close(() => resolve()));
  });

  test('in-process MCP initialization and tool discovery exposes only implemented tools', async () => {
    const server = createSurakshaMcpServer();
    const client = new Client({ name: 'test-client', version: '1.0.0' });
    const [ct, st] = InMemoryTransport.createLinkedPair();

    await server.connect(st);
    await client.connect(ct);
    try {
      const list = await client.listTools();
      const names = list.tools.map((t) => t.name).sort();
      assert.deepEqual(names, [...MCP_IMPLEMENTED_TOOL_NAMES].sort());

      // Firebase-only tools must not be claimed as callable via MCP.
      const discoveredSet = new Set<string>(names);
      for (const unavailableName of ['get_scan_history', 'save_investigation', 'submit_scan_feedback']) {
        assert.equal(discoveredSet.has(unavailableName), false);
        const entry = MCP_APPROVED_TOOLS.find((t) => t.name === unavailableName);
        assert.ok(entry);
        assert.equal(entry.implemented, false);
        assert.equal(entry.status, 'unavailable');
      }
    } finally {
      await client.close();
      await server.close();
    }
  });

  test('in-process calls to all three implemented tools succeed without external threat-intel keys', async () => {
    delete process.env.MCP_SERVER_URL;

    const gsb = await callMcpTool('check_url_reputation', { url: 'https://example.com/login' });
    assert.equal(gsb.transport, 'in_process_mcp');
    assert.equal(gsb.status, 'ok');
    assert.equal((gsb.data as { reputation: { status: string } }).reputation.status, 'unconfigured');

    const vt = await callMcpTool('check_url_threat_intelligence', { url: 'https://example.com/login' });
    assert.equal(vt.transport, 'in_process_mcp');
    assert.equal(vt.status, 'ok');
    assert.equal((vt.data as { reputation: { status: string } }).reputation.status, 'unconfigured');

    const rag = await callMcpTool('retrieve_security_guidance', { query: 'UPI fraud report 1930', topK: 2 });
    assert.equal(rag.transport, 'in_process_mcp');
    assert.equal(rag.status, 'ok');
    const ragResults = (rag.data as { results: unknown[] }).results;
    assert.ok(Array.isArray(ragResults) && ragResults.length >= 1);
  });

  test('invalid inputs are rejected by URL validation and Zod schemas', async () => {
    delete process.env.MCP_SERVER_URL;

    const badScheme = await callMcpTool('check_url_reputation', { url: 'javascript:alert(1)' });
    assert.equal(badScheme.status, 'error');

    const badUrl = await callMcpTool('check_url_threat_intelligence', { url: 'not-a-valid-url' });
    assert.equal(badUrl.status, 'error');

    const badTopK = await callMcpTool('retrieve_security_guidance', { query: 'phishing', topK: 99 });
    assert.equal(badTopK.status, 'error');

    const shortQuery = await callMcpTool('retrieve_security_guidance', { query: 'a' });
    assert.equal(shortQuery.status, 'error');
  });

  test('GET /mcp/health returns diagnostics without secrets and unknown /mcp paths return JSON 404', async () => {
    const res = await fetch(`${baseUrl}/mcp/health`);
    assert.equal(res.status, 200);
    const body = (await res.json()) as Record<string, unknown>;
    assert.equal(body.status, 'ok');
    assert.equal(body.transport, 'streamable_http');
    assert.equal(body.endpoint, '/mcp');
    assert.deepEqual(body.availableTools, [...MCP_IMPLEMENTED_TOOL_NAMES]);
    assert.equal('GEMINI_API_KEY' in body, false);
    assert.equal('GOOGLE_SAFE_BROWSING_API_KEY' in body, false);
    assert.equal('VIRUSTOTAL_API_KEY' in body, false);

    const missing = await fetch(`${baseUrl}/mcp/nonexistent`);
    assert.equal(missing.status, 404);
    const missingBody = (await missing.json()) as { error?: string };
    assert.ok(missingBody.error);
  });

  test('Streamable HTTP /mcp supports full stateful initialize, listTools, callTool, and DELETE lifecycle', async () => {
    const client = new Client({ name: 'http-test-client', version: '1.0.0' });
    const transport = new StreamableHTTPClientTransport(new URL(`${baseUrl}/mcp`));

    await client.connect(transport);
    try {
      assert.ok(transport.sessionId && transport.sessionId.length > 0);

      const list = await client.listTools();
      assert.deepEqual(
        list.tools.map((t) => t.name).sort(),
        [...MCP_IMPLEMENTED_TOOL_NAMES].sort()
      );

      const ragRes = await client.callTool({
        name: 'retrieve_security_guidance',
        arguments: { query: 'how to report cyber fraud in India', topK: 2 },
      });
      assert.equal(ragRes.isError, undefined);
      const ragText = (ragRes.content as Array<{ type: string; text: string }>)[0].text;
      const parsed = JSON.parse(ragText) as { results: unknown[] };
      assert.ok(parsed.results.length >= 1);

      const badUrlRes = await client.callTool({
        name: 'check_url_reputation',
        arguments: { url: 'ftp://example.com/file' },
      });
      assert.equal(badUrlRes.isError, true);
    } finally {
      await transport.terminateSession();
      await client.close();
    }
  });

  test('Streamable HTTP enforces session validation and CORS origin checks', async () => {
    const noSessionPost = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
    });
    assert.equal(noSessionPost.status, 400);

    const badSessionPost = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        'Mcp-Session-Id': 'does-not-exist-session',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
    });
    assert.equal(badSessionPost.status, 404);

    const noSessionGet = await fetch(`${baseUrl}/mcp`);
    assert.equal(noSessionGet.status, 400);

    const badSessionDelete = await fetch(`${baseUrl}/mcp`, {
      method: 'DELETE',
      headers: { 'Mcp-Session-Id': 'does-not-exist-session' },
    });
    assert.equal(badSessionDelete.status, 404);

    const blockedCors = await fetch(`${baseUrl}/mcp/health`, {
      headers: { Origin: 'https://evil-attacker.example' },
    });
    assert.equal(blockedCors.status, 403);
  });

  test('mcpClient connects to external MCP_SERVER_URL and never silently falls back on error', async () => {
    process.env.MCP_SERVER_URL = `${baseUrl}/mcp`;
    try {
      const statusOk = await getMcpStatus(5000);
      assert.equal(statusOk.mode, 'streamable_http');
      assert.equal(statusOk.status, 'connected');
      assert.deepEqual([...statusOk.availableTools].sort(), [...MCP_IMPLEMENTED_TOOL_NAMES].sort());

      const callOk = await callMcpTool('check_url_reputation', { url: 'https://example.org' }, 5000);
      assert.equal(callOk.transport, 'streamable_http');
      assert.equal(callOk.status, 'ok');

      // Point to an unreachable URL — must report error with streamable_http transport, never in_process_mcp.
      process.env.MCP_SERVER_URL = 'http://127.0.0.1:1/mcp';
      const statusErr = await getMcpStatus(1500);
      assert.equal(statusErr.mode, 'streamable_http');
      assert.equal(statusErr.status, 'error');

      const callErr = await callMcpTool('check_url_reputation', { url: 'https://example.org' }, 1500);
      assert.equal(callErr.transport, 'streamable_http');
      assert.equal(callErr.status, 'error');
      assert.ok(callErr.error);
    } finally {
      delete process.env.MCP_SERVER_URL;
    }
  });

  test('existing /api/health endpoint continues working alongside /mcp', async () => {
    const res = await fetch(`${baseUrl}/api/health`);
    assert.equal(res.status, 200);
    const body = (await res.json()) as { ok: boolean; service: string };
    assert.equal(body.ok, true);
    assert.equal(body.service, 'SurakshaNetra AI API');
  });
});
