import { GoogleGenAI } from '@google/genai';

let cachedClient: GoogleGenAI | null = null;

function getGeminiClient(): GoogleGenAI | null {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey) return null;
  if (!cachedClient) {
    cachedClient = new GoogleGenAI({
      apiKey,
      httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
    });
  }
  return cachedClient;
}

export async function callGeminiIntelligence(params: {
  systemInstruction: string;
  prompt: string;
}): Promise<{ ok: true; text: string } | { ok: false; code: 'NO_KEY' | 'UPSTREAM_ERROR'; message: string }> {
  const ai = getGeminiClient();
  if (!ai) {
    return {
      ok: false,
      code: 'NO_KEY',
      message: 'AI summary credentials are not configured in this environment. Showing deterministic platform intelligence instead.',
    };
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 18000);
    const interaction = await Promise.race([
      ai.interactions.create({
        model: 'gemini-4-hydrogen',
        input: params.prompt,
        system_instruction: params.systemInstruction,
        generation_config: {
          thinking_level: 'low',
        },
        store: false,
      }),
      new Promise<never>((_, reject) => {
        controller.signal.addEventListener('abort', () =>
          reject(new Error('AI summary timed out; showing deterministic platform summary.')),
        );
      }),
    ]).finally(() => clearTimeout(timer));
    const text = interaction.output_text?.trim();
    if (!text) {
      return {
        ok: false,
        code: 'UPSTREAM_ERROR',
        message: 'Gemini returned an empty response.',
      };
    }
    return { ok: true, text };
  } catch (err) {
    return {
      ok: false,
      code: 'UPSTREAM_ERROR',
      message: err instanceof Error ? err.message : 'Gemini request failed.',
    };
  }
}
