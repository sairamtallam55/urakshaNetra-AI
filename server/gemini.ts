import { GoogleGenAI } from '@google/genai';

let cachedClient: GoogleGenAI | null = null;
let cachedApiKey: string | null = null;

export function isGeminiConfigured(): boolean {
  const key = process.env.GEMINI_API_KEY?.trim();
  return Boolean(key && key.length > 5 && !key.includes('MY_GEMINI_API_KEY'));
}

export function getGeminiClient(): GoogleGenAI {
  if (!isGeminiConfigured()) {
    throw new Error('GEMINI_API_KEY is not configured in the server environment.');
  }
  const apiKey = process.env.GEMINI_API_KEY!.trim();
  if (!cachedClient || cachedApiKey !== apiKey) {
    cachedClient = new GoogleGenAI({
      apiKey,
      httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
    });
    cachedApiKey = apiKey;
  }
  return cachedClient;
}

export const TEXT_MODEL = 'gemini-helium';
export const EMBEDDING_MODEL = 'gemini-embedding-2';

export async function runStructuredInteraction<T>(opts: {
  systemInstruction: string;
  input: string | Array<{ type: 'text'; text: string } | { type: 'image'; mime_type: string; data: string }>;
  schema: Record<string, unknown>;
  thinkingLevel?: 'minimal' | 'low' | 'medium' | 'high';
  timeoutMs?: number;
}): Promise<T> {
  const ai = getGeminiClient();
  const timeoutMs = opts.timeoutMs ?? 25000;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const interaction = await Promise.race([
      ai.interactions.create({
        model: TEXT_MODEL,
        system_instruction: opts.systemInstruction,
        input: opts.input as never,
        store: false,
        generation_config: opts.thinkingLevel
          ? { thinking_level: opts.thinkingLevel }
          : undefined,
        response_format: {
          type: 'text',
          mime_type: 'application/json',
          schema: opts.schema,
        },
      }),
      new Promise<never>((_, reject) =>
        controller.signal.addEventListener('abort', () =>
          reject(new Error(`Gemini request timed out after ${timeoutMs}ms`))
        )
      ),
    ]);

    const raw = (interaction.output_text ?? '').trim();
    if (!raw) {
      throw new Error('Gemini returned an empty response.');
    }
    return JSON.parse(raw) as T;
  } finally {
    clearTimeout(timer);
  }
}
