# SurakshaNetra AI

Agentic AI-Powered Scam & Phishing Detection Platform built for **PS-08: Agentic AI / Cyber Security** with **Firebase Firestore**, **Gemini Interactions API**, **Model Context Protocol (MCP)**, and **RAG**.

## Architecture
- **Frontend**: React 19, Vite, Tailwind CSS v4 (dark & light themes), Chart.js analytics, Lucide icons, jsPDF report export.
- **Backend**: Express (`server.ts`) hosting REST endpoints, multi-agent ReAct orchestrator, PII masker, URL static analyzer, RAG retrieval, and official `@modelcontextprotocol/sdk` client/server.
- **Database & Auth**: **Firebase Firestore** (with hardened `firestore.rules` and `firebase-blueprint.json`) and **Firebase Authentication** (Google Sign-In).
- **AI Agents (5)**:
  1. Text Analysis Agent (urgency, threats, OTP/PIN/KYC, social engineering, prompt injection)
  2. URL Intelligence Agent (static structural parsing + MCP Safe Browsing & VirusTotal checks — never opens/visits URLs)
  3. Sender & Identity Agent (claimed organization & free-mail impersonation checks)
  4. Safety Advisor Agent (RAG retrieval + English, Telugu, and Hindi advisories)
  5. Review & Verification Agent (consistency auditing & anti-false-safety checks)

## Quick Start
1. Install dependencies: `npm install`
2. Copy `.env.example` to `.env` and fill in your server-side keys:
   - `GEMINI_API_KEY` (required for Gemini agents, Vision OCR, embeddings, and Copilot)
   - `GOOGLE_SAFE_BROWSING_API_KEY` (optional, enables live Safe Browsing URL reputation checks)
   - `VIRUSTOTAL_API_KEY` (optional, enables extended VirusTotal URL stats)
   - `MCP_SERVER_URL` (optional, connects external Streamable HTTP MCP server; defaults to in-process official MCP SDK server)
3. Start development server: `npm run dev`
4. Run unit tests: `npm test`
5. Build production bundle: `npm run build`

## Firebase Setup
- Database configuration is stored in `firebase-applet-config.json`.
- Security rules live in `firestore.rules` and enforce default-deny, strict ownership checks, PII isolation on `/users/{uid}`, immutable `/audit_logs`, and Master Gate checks on scan subcollections.
- To authorize additional administrators, run `ADMIN_EMAIL=you@example.com node scripts/create-admin.js` for step-by-step instructions.

## Security Guardrails
- User-submitted URLs are **never** fetched, opened, previewed, or crawled.
- Sensitive OTPs, PINs, card numbers, PAN/Aadhaar-like numbers, and phone numbers are masked before storage.
- Untrusted message content is wrapped inside neutralized delimiters to resist prompt injection.
- Unknown and unavailable threat checks never count as proof of safety.
- No API keys are exposed in browser bundles.
