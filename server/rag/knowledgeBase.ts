import { EMBEDDING_MODEL, getGeminiClient, isGeminiConfigured } from '../gemini.ts';

export interface KnowledgeChunk {
  id: string;
  title: string;
  source: string;
  url: string;
  category: 'upi_banking' | 'otp_kyc' | 'job_scam' | 'phishing_links' | 'reporting' | 'general';
  content: string;
  keywords: string[];
  embedding?: number[];
}

export const INITIAL_KNOWLEDGE_BASE: KnowledgeChunk[] = [
  {
    id: 'ncrp-reporting-1930',
    title: 'Immediate Cyber Financial Fraud Reporting (1930 & NCRP)',
    source: 'Indian Cyber Crime Coordination Centre (I4C) / National Cyber Crime Reporting Portal',
    url: 'https://cybercrime.gov.in',
    category: 'reporting',
    content:
      'If you suspect financial cyber fraud or have already transferred money, immediately call the National Cyber Crime Helpline 1930 (available 24x7) and file a complaint at cybercrime.gov.in. Early reporting enables the Citizen Financial Cyber Fraud Reporting and Management System (CFCFRMS) to attempt freezing funds before they are withdrawn. Preserve screenshots, transaction UTR numbers, sender phone numbers, and URLs without clicking links again.',
    keywords: ['1930', 'cybercrime', 'ncrp', 'report', 'fraud', 'money', 'lost', 'complaint', 'i4c', 'cfcfrms'],
  },
  {
    id: 'rbi-otp-kyc',
    title: 'Never Share OTP, UPI PIN, CVV, or KYC Passwords',
    source: 'Reserve Bank of India (RBI Kehta Hai)',
    url: 'https://www.rbi.org.in',
    category: 'otp_kyc',
    content:
      'Banks, RBI, UPI apps, and government agencies never call, SMS, or email asking for your OTP, ATM/UPI PIN, CVV, net banking password, or remote screen-sharing app installation (such as AnyDesk or TeamViewer). Receiving money on UPI NEVER requires entering your UPI PIN. For KYC updates, visit your official bank branch or use only the verified official mobile app typed manually.',
    keywords: ['otp', 'kyc', 'pin', 'upi', 'cvv', 'rbi', 'password', 'anydesk', 'screen share', 'bank', 'blocked', 'suspended'],
  },
  {
    id: 'cert-in-phishing-links',
    title: 'Identifying Phishing URLs and Impersonated Domains',
    source: 'CERT-In (Indian Computer Emergency Response Team)',
    url: 'https://www.cert-in.org.in',
    category: 'phishing_links',
    content:
      'Attackers frequently register lookalike domains (typosquatting), use shortened links, insert brand names in subdomains (e.g., sbi-login.verify-example.xyz), or use raw IP addresses and punycode to disguise malicious destinations. Never click links in unsolicited SMS, WhatsApp, or email messages. Verify domains directly by typing the official organization URL in your browser. Forward suspicious spam emails to phishing reporting channels and preserve full headers.',
    keywords: ['url', 'link', 'phishing', 'domain', 'cert-in', 'subdomain', 'shortener', 'http', 'fake website', 'login'],
  },
  {
    id: 'i4c-digital-arrest',
    title: 'Digital Arrest & Law Enforcement Impersonation Advisory',
    source: 'Indian Cyber Crime Coordination Centre (I4C)',
    url: 'https://cybercrime.gov.in',
    category: 'general',
    content:
      'No law enforcement agency (Police, CBI, ED, Customs, or Cyber Cell) conducts "digital arrests", demands video-call confinement, or asks citizens to transfer money into "safe verification accounts". Disconnect immediately if pressured with arrest threats, courier parcel contraband claims, or Aadhaar misuse allegations. Verify with local police and report the caller at cybercrime.gov.in or 1930.',
    keywords: ['digital arrest', 'police', 'cbi', 'customs', 'ed', 'warrant', 'parcel', 'drugs', 'aadhaar', 'video call', 'threat'],
  },
  {
    id: 'rbi-part-time-job',
    title: 'Part-Time Task & Fake Job Offer Scams',
    source: 'I4C / RBI Financial Awareness',
    url: 'https://cybercrime.gov.in',
    category: 'job_scam',
    content:
      'Legitimate employers never ask candidates to pay registration fees, security deposits, or prepaid "task deposits" to unlock higher earnings for liking videos, rating hotels, or reviewing products. Be wary of unsolicited WhatsApp/Telegram job offers promising unusually high daily payouts, HR emails from free webmail addresses (gmail.com, yahoo.com), or urgent onboarding links.',
    keywords: ['job', 'part-time', 'telegram', 'whatsapp', 'task', 'registration fee', 'salary', 'earn daily', 'prepaid', 'review', 'hr'],
  },
  {
    id: 'banking-electricity-bills',
    title: 'Utility Disconnection & Fake Courier Delivery Messages',
    source: 'Official Indian Banking Security Guidance',
    url: 'https://www.rbi.org.in',
    category: 'upi_banking',
    content:
      'Fraudsters send urgent SMS alerts threatening power disconnection tonight, SIM deactivation, or failed courier delivery with a small fee (₹2–₹10) to lure victims into entering card details or downloading APK files. Always verify bills inside the official utility provider app or portal, and never install APK files sent over WhatsApp or SMS.',
    keywords: ['electricity', 'bill', 'disconnection', 'power', 'courier', 'parcel', 'delivery', 'apk', 'sim', 'trai', 'overdue'],
  },
];

let lastEmbeddingRetryAt = 0;
const EMBEDDING_RETRY_COOLDOWN_MS = 60_000;

function cosineSimilarity(a: number[], b: number[]): number {
  let dot = 0;
  let normA = 0;
  let normB = 0;
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    dot += a[i] * b[i];
    normA += a[i] * a[i];
    normB += b[i] * b[i];
  }
  if (normA === 0 || normB === 0) return 0;
  return dot / (Math.sqrt(normA) * Math.sqrt(normB));
}

function lexicalScore(queryText: string, chunk: KnowledgeChunk): number {
  const qTokens = queryText
    .toLowerCase()
    .split(/[^a-z0-9\u0900-\u097F\u0C00-\u0C7F]+/)
    .filter((t) => t.length >= 2);
  if (qTokens.length === 0) return 0;

  const hay = `${chunk.title} ${chunk.content} ${chunk.keywords.join(' ')}`.toLowerCase();
  let hits = 0;
  for (const token of qTokens) {
    if (chunk.keywords.includes(token)) hits += 2.5;
    else if (hay.includes(token)) hits += 1;
  }
  return Math.min(1, hits / Math.max(4, qTokens.length * 1.4));
}

async function embedWithTimeout(texts: string[], timeoutMs = 3500) {
  const ai = getGeminiClient();
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      ai.models.embedContent({
        model: EMBEDDING_MODEL,
        contents: texts,
      }),
      new Promise<never>((_, rej) => {
        timer = setTimeout(() => rej(new Error('Embedding timeout')), timeoutMs);
        timer.unref?.();
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function ensureEmbeddings(): Promise<boolean> {
  const allReady = INITIAL_KNOWLEDGE_BASE.every((c) => Array.isArray(c.embedding) && c.embedding.length > 0);
  if (allReady) return true;
  if (!isGeminiConfigured()) return false;
  if (Date.now() < lastEmbeddingRetryAt) return false;

  lastEmbeddingRetryAt = Date.now() + EMBEDDING_RETRY_COOLDOWN_MS;
  try {
    const res = await embedWithTimeout(INITIAL_KNOWLEDGE_BASE.map((c) => `${c.title}\n${c.content}`));
    const embeddings = res.embeddings ?? [];
    for (let i = 0; i < INITIAL_KNOWLEDGE_BASE.length; i++) {
      const vec = embeddings[i]?.values;
      if (Array.isArray(vec) && vec.length > 0) {
        INITIAL_KNOWLEDGE_BASE[i].embedding = vec;
      }
    }
    const ready = INITIAL_KNOWLEDGE_BASE.every((c) => Array.isArray(c.embedding) && c.embedding.length > 0);
    if (ready) lastEmbeddingRetryAt = 0;
    return ready;
  } catch {
    // Gracefully fall back to lexical retrieval and retry after cooldown.
    return false;
  }
}

export interface RetrievedGuidance {
  id: string;
  title: string;
  source: string;
  url: string;
  category: string;
  excerpt: string;
  relevanceScore: number;
  retrievalMode: 'semantic_vector' | 'lexical_fallback';
}

export async function retrieveSecurityGuidance(
  queryText: string,
  topK = 3
): Promise<{ results: RetrievedGuidance[]; retrievalMode: 'semantic_vector' | 'lexical_fallback' }> {
  const hasVectors = await ensureEmbeddings();
  let queryVec: number[] | null = null;

  if (hasVectors && isGeminiConfigured()) {
    try {
      const qRes = await embedWithTimeout([queryText.slice(0, 1500)]);
      const vec = qRes.embeddings?.[0]?.values;
      if (Array.isArray(vec) && vec.length > 0) {
        queryVec = vec;
      }
    } catch {
      queryVec = null;
    }
  }

  const mode: 'semantic_vector' | 'lexical_fallback' = queryVec ? 'semantic_vector' : 'lexical_fallback';

  const scored = INITIAL_KNOWLEDGE_BASE.map((chunk) => {
    const lex = lexicalScore(queryText, chunk);
    const vecScore = queryVec && chunk.embedding ? Math.max(0, cosineSimilarity(queryVec, chunk.embedding)) : 0;
    const score = queryVec ? vecScore * 0.72 + lex * 0.28 : lex;
    return {
      id: chunk.id,
      title: chunk.title,
      source: chunk.source,
      url: chunk.url,
      category: chunk.category,
      excerpt: chunk.content,
      relevanceScore: Number(score.toFixed(3)),
      retrievalMode: mode,
    };
  })
    .filter((item) => item.relevanceScore > 0.08)
    .sort((a, b) => b.relevanceScore - a.relevanceScore)
    .slice(0, topK);

  // If nothing scored meaningfully, return general reporting guidance honestly.
  if (scored.length === 0) {
    return {
      results: [],
      retrievalMode: mode,
    };
  }

  return { results: scored, retrievalMode: mode };
}
