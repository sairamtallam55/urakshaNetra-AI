import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { checkGoogleSafeBrowsing, checkVirusTotalUrl } from '../tools/threatIntel.ts';
import { retrieveSecurityGuidance } from '../rag/knowledgeBase.ts';
import { inspectUrlSafely } from '../security/sanitizer.ts';

export const MCP_SERVER_NAME = 'surakshanetra-mcp-server';
export const MCP_SERVER_VERSION = '1.0.0';

export const MCP_IMPLEMENTED_TOOL_NAMES = [
  'check_url_reputation',
  'check_url_threat_intelligence',
  'retrieve_security_guidance',
] as const;

export type McpImplementedToolName = (typeof MCP_IMPLEMENTED_TOOL_NAMES)[number];

export interface McpToolCatalogEntry {
  name: string;
  provider: string;
  description: string;
  implemented: boolean;
  status: 'available' | 'unavailable';
  availabilityNote?: string;
}

function safeErrorText(err: unknown, fallback: string): string {
  const msg = err instanceof Error ? err.message : fallback;
  // Never echo potential key query params or bearer tokens back over MCP.
  return msg.replace(/([?&]key=)[^&\s]+/gi, '$1[REDACTED]').replace(/(Bearer\s+)[A-Za-z0-9._\-]+/gi, '$1[REDACTED]');
}

export function createSurakshaMcpServer(): McpServer {
  const server = new McpServer({
    name: MCP_SERVER_NAME,
    version: MCP_SERVER_VERSION,
  });

  server.registerTool(
    'check_url_reputation',
    {
      title: 'Check URL Reputation (Safe Browsing)',
      description: 'Checks a submitted URL against Google Safe Browsing threat lists without visiting or fetching the URL.',
      inputSchema: {
        url: z.string().min(4).max(2048),
      },
    },
    async ({ url }) => {
      try {
        const inspected = inspectUrlSafely(url);
        if (!inspected) {
          return {
            isError: true,
            content: [{ type: 'text', text: JSON.stringify({ status: 'unknown', error: 'Invalid HTTP/HTTPS URL syntax.' }) }],
          };
        }
        const result = await checkGoogleSafeBrowsing(inspected.normalized);
        return {
          content: [{ type: 'text', text: JSON.stringify({ inspected, reputation: result }) }],
        };
      } catch (err) {
        return {
          isError: true,
          content: [{ type: 'text', text: JSON.stringify({ status: 'unavailable', error: safeErrorText(err, 'Safe Browsing check failed.') }) }],
        };
      }
    }
  );

  server.registerTool(
    'check_url_threat_intelligence',
    {
      title: 'Extended URL Intelligence (VirusTotal)',
      description: 'Retrieves cached URL detection statistics from VirusTotal API without opening or crawling the destination.',
      inputSchema: {
        url: z.string().min(4).max(2048),
      },
    },
    async ({ url }) => {
      try {
        const inspected = inspectUrlSafely(url);
        if (!inspected) {
          return {
            isError: true,
            content: [{ type: 'text', text: JSON.stringify({ status: 'unknown', error: 'Invalid HTTP/HTTPS URL syntax.' }) }],
          };
        }
        const result = await checkVirusTotalUrl(inspected.normalized);
        return {
          content: [{ type: 'text', text: JSON.stringify({ inspected, reputation: result }) }],
        };
      } catch (err) {
        return {
          isError: true,
          content: [{ type: 'text', text: JSON.stringify({ status: 'unavailable', error: safeErrorText(err, 'VirusTotal check failed.') }) }],
        };
      }
    }
  );

  server.registerTool(
    'retrieve_security_guidance',
    {
      title: 'Retrieve Cybersecurity Guidance (RAG)',
      description: 'Searches trusted I4C, NCRP 1930, CERT-In, and RBI cybersecurity guidance passages.',
      inputSchema: {
        query: z.string().min(2).max(1500),
        topK: z.number().int().min(1).max(6).optional(),
      },
    },
    async ({ query, topK }) => {
      try {
        const res = await retrieveSecurityGuidance(query, topK ?? 3);
        return {
          content: [{ type: 'text', text: JSON.stringify(res) }],
        };
      } catch (err) {
        return {
          isError: true,
          content: [{ type: 'text', text: JSON.stringify({ error: safeErrorText(err, 'Security guidance lookup failed.') }) }],
        };
      }
    }
  );

  return server;
}

export const MCP_APPROVED_TOOLS: readonly McpToolCatalogEntry[] = [
  {
    name: 'check_url_reputation',
    provider: 'Google Safe Browsing API (optional)',
    description: 'Inspects submitted URLs against phishing, malware, and unwanted software threat lists without visiting links.',
    implemented: true,
    status: 'available',
    availabilityNote: 'Callable via MCP. Returns unconfigured status when GOOGLE_SAFE_BROWSING_API_KEY is not set.',
  },
  {
    name: 'check_url_threat_intelligence',
    provider: 'VirusTotal API (optional)',
    description: 'Retrieves domain/URL vendor detection counts and timestamps using base64url lookup without visiting links.',
    implemented: true,
    status: 'available',
    availabilityNote: 'Callable via MCP. Returns unconfigured status when VIRUSTOTAL_API_KEY is not set.',
  },
  {
    name: 'retrieve_security_guidance',
    provider: 'Local RAG Knowledge Base (I4C / CERT-In / RBI)',
    description: 'Semantic (Gemini embeddings) or lexical retrieval over official Indian cybersecurity awareness guidance.',
    implemented: true,
    status: 'available',
    availabilityNote: 'Callable via MCP. Uses Gemini embeddings when GEMINI_API_KEY is set, with lexical fallback.',
  },
  {
    name: 'get_scan_history',
    provider: 'Firebase Firestore (Client-Side Only)',
    description: 'Retrieves prior masked investigations strictly for the authenticated owner.',
    implemented: false,
    status: 'unavailable',
    availabilityNote: 'Unavailable via MCP. Handled directly in the signed-in web app under Firebase Auth and firestore.rules.',
  },
  {
    name: 'save_investigation',
    provider: 'Firebase Firestore (Client-Side Only)',
    description: 'Persists masked scan reports, signals, and agent traces under hardened Firestore rules.',
    implemented: false,
    status: 'unavailable',
    availabilityNote: 'Unavailable via MCP. Handled directly in the signed-in web app under Firebase Auth and firestore.rules.',
  },
  {
    name: 'submit_scan_feedback',
    provider: 'Firebase Firestore (Client-Side Only)',
    description: 'Records user accuracy feedback (correct, incorrect, uncertain) for human-in-the-loop review.',
    implemented: false,
    status: 'unavailable',
    availabilityNote: 'Unavailable via MCP. Handled directly in the signed-in web app under Firebase Auth and firestore.rules.',
  },
] as const;
