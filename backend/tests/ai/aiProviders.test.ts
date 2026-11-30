import { describe, expect, it, vi } from 'vitest';
import { parseEnv } from '../../src/config/env.js';
import type { AIExplanationInput } from '../../src/domain/ai/aiExplanation.types.js';
import {
  DEFAULT_GEMINI_BASE_URL,
  DEFAULT_GEMINI_MODEL,
  GeminiExplanationProvider,
} from '../../src/services/ai/geminiProvider.js';
import {
  DEFAULT_GROQ_BASE_URL,
  DEFAULT_GROQ_MODEL,
  GroqExplanationProvider,
} from '../../src/services/ai/groqProvider.js';

const baseEnvInput: Record<string, string> = {
  NODE_ENV: 'test',
  PORT: '4000',
  MONGODB_URI: 'mongodb://127.0.0.1:27017/cybershield_test',
  FIREBASE_PROJECT_ID: 'cybershield-test',
};

const sampleInput: AIExplanationInput = {
  scanType: 'URL',
  verdict: 'MALICIOUS',
  assessmentLevel: 'HIGH_COVERAGE',
  appliedRuleDescriptions: [
    'Credible high-severity detections met the deterministic malicious threshold.',
  ],
  providerStatus: [
    {
      providerName: 'virustotal',
      available: true,
      queryStatus: 'COMPLETED',
      errorCategory: 'NONE',
    },
  ],
  evidenceAvailable: true,
  evidenceRetentionExpired: false,
  evidenceCount: 1,
  evidenceSummaries: [
    {
      source: 'virustotal',
      origin: 'PROVIDER',
      indicatorType: 'URL',
      severity: 'HIGH',
      confidence: 'HIGH',
      reliability: 'MEDIUM',
      summary: 'Detected phishing indicators.',
    },
  ],
};

const validStructuredOutput = {
  summary: 'Multiple security signals indicate this scanned URL is malicious.',
  keyFindings: ['VirusTotal reported high-severity phishing indicators.'],
  recommendedActions: ['Avoid opening the link and do not enter credentials.'],
  limitations: 'Explanation summarizes retained provider evidence only.',
};

function streamingAbortableResponse(signal?: AbortSignal): {
  response: Response;
  cancelled: () => boolean;
} {
  let wasCancelled = false;
  const body = new ReadableStream<Uint8Array>({
    start(controller) {
      signal?.addEventListener(
        'abort',
        () => {
          wasCancelled = true;
          controller.error(signal.reason ?? new DOMException('Aborted', 'AbortError'));
        },
        { once: true },
      );
    },
    cancel() {
      wasCancelled = true;
    },
  });

  return {
    response: new Response(body, {
      status: 200,
      headers: { 'content-type': 'application/json' },
    }),
    cancelled: () => wasCancelled,
  };
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

function textResponse(body: string, status = 200): Response {
  return new Response(body, {
    status,
    headers: { 'content-type': 'text/plain' },
  });
}

describe('AI explanation env configuration', () => {
  it('provides safe defaults when Gemini and Groq are disabled', () => {
    const parsed = parseEnv(baseEnvInput);

    expect(parsed.GEMINI_ENABLED).toBe(false);
    expect(parsed.GEMINI_API_KEY).toBe('');
    expect(parsed.GEMINI_MODEL).toBe('gemini-2.5-flash');
    expect(parsed.GROQ_ENABLED).toBe(false);
    expect(parsed.GROQ_API_KEY).toBe('');
    expect(parsed.GROQ_MODEL).toBe('llama-3.3-70b-versatile');
    expect(parsed.AI_EXPLANATION_TIMEOUT_MS).toBe(8000);
  });

  it('requires GEMINI_API_KEY when GEMINI_ENABLED is true', () => {
    expect(() =>
      parseEnv({
        ...baseEnvInput,
        GEMINI_ENABLED: 'true',
      }),
    ).toThrow(/GEMINI_API_KEY/);
  });

  it('requires GROQ_API_KEY when GROQ_ENABLED is true', () => {
    expect(() =>
      parseEnv({
        ...baseEnvInput,
        GROQ_ENABLED: 'true',
      }),
    ).toThrow(/GROQ_API_KEY/);
  });

  it('enforces AI_EXPLANATION_TIMEOUT_MS bounds between 500 and 30000', () => {
    expect(() =>
      parseEnv({
        ...baseEnvInput,
        AI_EXPLANATION_TIMEOUT_MS: '499',
      }),
    ).toThrow(/AI_EXPLANATION_TIMEOUT_MS/);

    expect(() =>
      parseEnv({
        ...baseEnvInput,
        AI_EXPLANATION_TIMEOUT_MS: '30001',
      }),
    ).toThrow(/AI_EXPLANATION_TIMEOUT_MS/);

    const minValid = parseEnv({
      ...baseEnvInput,
      AI_EXPLANATION_TIMEOUT_MS: '500',
    });
    const maxValid = parseEnv({
      ...baseEnvInput,
      AI_EXPLANATION_TIMEOUT_MS: '30000',
    });

    expect(minValid.AI_EXPLANATION_TIMEOUT_MS).toBe(500);
    expect(maxValid.AI_EXPLANATION_TIMEOUT_MS).toBe(30000);
  });
});

describe('GeminiExplanationProvider', () => {
  const apiKey = 'gemini-secret-test-key-12345';

  it('sends expected request without tools or key in URL and parses valid JSON output', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValueOnce(
      jsonResponse({
        candidates: [
          {
            finishReason: 'STOP',
            content: {
              parts: [{ text: JSON.stringify(validStructuredOutput) }],
            },
          },
        ],
      }),
    );

    const provider = new GeminiExplanationProvider({
      apiKey,
      fetchFn: fetchMock,
    });

    const result = await provider.explainScan(sampleInput);

    expect(result).toEqual(validStructuredOutput);
    expect(fetchMock).toHaveBeenCalledTimes(1);

    const [url, init] = fetchMock.mock.calls[0]!;
    expect(String(url)).toBe(
      `${DEFAULT_GEMINI_BASE_URL}/models/${DEFAULT_GEMINI_MODEL}:generateContent`,
    );
    expect(String(url)).not.toContain(apiKey);
    expect(init?.method).toBe('POST');

    const headers = new Headers(init?.headers);
    expect(headers.get('x-goog-api-key')).toBe(apiKey);
    expect(headers.get('content-type')).toBe('application/json');

    const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
    expect(body).not.toHaveProperty('tools');
    expect(body).not.toHaveProperty('toolConfig');
    expect(body).not.toHaveProperty('functions');
    expect(body.generationConfig).toMatchObject({
      responseMimeType: 'application/json',
    });
  });

  it.each([401, 403, 429, 500])(
    'throws sanitized error without API key on HTTP %i and does not retry',
    async (status) => {
      const fetchMock = vi
        .fn<typeof fetch>()
        .mockResolvedValueOnce(textResponse(`upstream error with ${apiKey}`, status));

      const provider = new GeminiExplanationProvider({
        apiKey,
        fetchFn: fetchMock,
      });

      const err = await provider.explainScan(sampleInput).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(Error);
      expect((err as Error).message).not.toContain(apiKey);
      expect(fetchMock).toHaveBeenCalledTimes(1);
    },
  );

  it('throws sanitized error without API key on network failure and does not retry', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockRejectedValueOnce(new Error(`ECONNREFUSED key=${apiKey}`));

    const provider = new GeminiExplanationProvider({
      apiKey,
      fetchFn: fetchMock,
    });

    const err = await provider.explainScan(sampleInput).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(Error);
    expect((err as Error).message).not.toContain(apiKey);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('distinguishes internal timeout (AIProviderTimeoutError) from external AbortSignal (AbortError)', async () => {
    const hangingFetch: typeof fetch = (_url, init) =>
      new Promise((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => {
          const abortErr = new Error('Aborted');
          abortErr.name = 'AbortError';
          reject(abortErr);
        });
      });

    vi.useFakeTimers();
    try {
      const timeoutProvider = new GeminiExplanationProvider({
        apiKey,
        timeoutMs: 500,
        fetchFn: hangingFetch,
      });

      const timeoutPromise = timeoutProvider
        .explainScan(sampleInput)
        .catch((e: unknown) => e);
      await vi.advanceTimersByTimeAsync(500);
      const timeoutErr = await timeoutPromise;
      expect(timeoutErr).toBeInstanceOf(Error);
      expect((timeoutErr as Error).name).toBe('AIProviderTimeoutError');
    } finally {
      vi.useRealTimers();
    }

    const externalController = new AbortController();
    const abortProvider = new GeminiExplanationProvider({
      apiKey,
      timeoutMs: 5000,
      fetchFn: hangingFetch,
    });

    const pending = abortProvider.explainScan(sampleInput, externalController.signal);
    externalController.abort();
    const abortErr = await pending.catch((e: unknown) => e);
    expect(abortErr).toBeInstanceOf(Error);
    expect((abortErr as Error).name).toBe('AbortError');
  });

  it('rejects immediately when given a pre-aborted AbortSignal', async () => {
    const fetchMock = vi.fn<typeof fetch>();
    const provider = new GeminiExplanationProvider({
      apiKey,
      fetchFn: fetchMock,
    });

    const controller = new AbortController();
    controller.abort();

    const err = await provider
      .explainScan(sampleInput, controller.signal)
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(Error);
    expect((err as Error).name).toBe('AbortError');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('rejects malformed JSON, unexpected envelopes, strict schema violations, and oversized responses', async () => {
    // 1. Malformed JSON envelope
    const malformedProvider = new GeminiExplanationProvider({
      apiKey,
      fetchFn: vi.fn<typeof fetch>().mockResolvedValueOnce(textResponse('{not-json', 200)),
    });
    await expect(malformedProvider.explainScan(sampleInput)).rejects.toThrow();

    // 2. Unexpected envelope (missing candidates text)
    const emptyEnvelopeProvider = new GeminiExplanationProvider({
      apiKey,
      fetchFn: vi.fn<typeof fetch>().mockResolvedValueOnce(jsonResponse({ candidates: [] })),
    });
    await expect(emptyEnvelopeProvider.explainScan(sampleInput)).rejects.toThrow();

    // 3. Extra verdict/riskLevel fields rejected by strict schema
    const extraFieldsProvider = new GeminiExplanationProvider({
      apiKey,
      fetchFn: vi.fn<typeof fetch>().mockResolvedValueOnce(
        jsonResponse({
          candidates: [
            {
              finishReason: 'STOP',
              content: {
                parts: [
                  {
                    text: JSON.stringify({
                      ...validStructuredOutput,
                      verdict: 'SAFE',
                      riskLevel: 'LOW',
                    }),
                  },
                ],
              },
            },
          ],
        }),
      ),
    });
    await expect(extraFieldsProvider.explainScan(sampleInput)).rejects.toThrow(
      /invalid structured output/i,
    );

    // 4. Oversized response rejected before parsing
    const oversizedProvider = new GeminiExplanationProvider({
      apiKey,
      maxResponseBytes: 64,
      fetchFn: vi
        .fn<typeof fetch>()
        .mockResolvedValueOnce(textResponse('x'.repeat(200), 200)),
    });
    await expect(oversizedProvider.explainScan(sampleInput)).rejects.toThrow(/size|limit|bytes/i);
  });

  it('rejects blocked prompts and missing or non-STOP finish reasons before parsing', async () => {
    const blockedProvider = new GeminiExplanationProvider({
      apiKey,
      fetchFn: vi.fn<typeof fetch>().mockResolvedValueOnce(
        jsonResponse({
          promptFeedback: { blockReason: 'SAFETY' },
          candidates: [
            {
              finishReason: 'STOP',
              content: { parts: [{ text: JSON.stringify(validStructuredOutput) }] },
            },
          ],
        }),
      ),
    });
    await expect(blockedProvider.explainScan(sampleInput)).rejects.toThrow(/blocked/i);

    for (const finishReason of [
      undefined,
      'SAFETY',
      'MAX_TOKENS',
      'RECITATION',
      'PROHIBITED_CONTENT',
      'OTHER',
    ]) {
      const provider = new GeminiExplanationProvider({
        apiKey,
        fetchFn: vi.fn<typeof fetch>().mockResolvedValueOnce(
          jsonResponse({
            candidates: [
              {
                ...(finishReason !== undefined ? { finishReason } : {}),
                content: { parts: [{ text: JSON.stringify(validStructuredOutput) }] },
              },
            ],
          }),
        ),
      });
      await expect(provider.explainScan(sampleInput)).rejects.toThrow(/STOP/);
    }
  });

  it('classifies internal timeout and external cancellation (string/Error/precedence) during body streaming', async () => {
    // 1. Internal timeout during streaming
    vi.useFakeTimers();
    try {
      const streamTimeoutProvider = new GeminiExplanationProvider({
        apiKey,
        timeoutMs: 500,
        fetchFn: async (_url, init) => streamingAbortableResponse(init?.signal).response,
      });

      const pending = streamTimeoutProvider
        .explainScan(sampleInput)
        .catch((e: unknown) => e);
      await vi.advanceTimersByTimeAsync(500);
      const err = await pending;
      expect(err).toBeInstanceOf(Error);
      expect((err as Error).name).toBe('AIProviderTimeoutError');
    } finally {
      vi.useRealTimers();
    }

    // 2. External cancellation during streaming with custom string reason
    const stringController = new AbortController();
    const stringProvider = new GeminiExplanationProvider({
      apiKey,
      timeoutMs: 5000,
      fetchFn: async (_url, init) => streamingAbortableResponse(init?.signal).response,
    });
    const stringPending = stringProvider
      .explainScan(sampleInput, stringController.signal)
      .catch((e: unknown) => e);
    await Promise.resolve();
    stringController.abort('user cancelled request');
    const stringErr = await stringPending;
    expect(stringErr).toBeInstanceOf(Error);
    expect((stringErr as Error).name).toBe('AbortError');

    // 3. External cancellation during streaming with Error reason
    const errController = new AbortController();
    const errProvider = new GeminiExplanationProvider({
      apiKey,
      timeoutMs: 5000,
      fetchFn: async (_url, init) => streamingAbortableResponse(init?.signal).response,
    });
    const errPending = errProvider
      .explainScan(sampleInput, errController.signal)
      .catch((e: unknown) => e);
    await Promise.resolve();
    errController.abort(new Error('socket closed by caller'));
    const customErr = await errPending;
    expect(customErr).toBeInstanceOf(Error);
    expect((customErr as Error).name).toBe('AbortError');

    // 4. External cancellation takes precedence over timeout
    vi.useFakeTimers();
    try {
      const raceController = new AbortController();
      const raceProvider = new GeminiExplanationProvider({
        apiKey,
        timeoutMs: 500,
        fetchFn: async (_url, init) => streamingAbortableResponse(init?.signal).response,
      });
      const racePending = raceProvider
        .explainScan(sampleInput, raceController.signal)
        .catch((e: unknown) => e);
      raceController.abort('caller cancelled first');
      await vi.advanceTimersByTimeAsync(500);
      const raceErr = await racePending;
      expect(raceErr).toBeInstanceOf(Error);
      expect((raceErr as Error).name).toBe('AbortError');
    } finally {
      vi.useRealTimers();
    }
  });
});

describe('GroqExplanationProvider', () => {
  const apiKey = 'gsk_groq_secret_test_key_67890';

  it('sends expected request without tools or key in URL and parses valid JSON output', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValueOnce(
      jsonResponse({
        choices: [
          {
            finish_reason: 'stop',
            message: {
              content: JSON.stringify(validStructuredOutput),
            },
          },
        ],
      }),
    );

    const provider = new GroqExplanationProvider({
      apiKey,
      fetchFn: fetchMock,
    });

    const result = await provider.explainScan(sampleInput);

    expect(result).toEqual(validStructuredOutput);
    expect(fetchMock).toHaveBeenCalledTimes(1);

    const [url, init] = fetchMock.mock.calls[0]!;
    expect(String(url)).toBe(`${DEFAULT_GROQ_BASE_URL}/chat/completions`);
    expect(String(url)).not.toContain(apiKey);
    expect(init?.method).toBe('POST');

    const headers = new Headers(init?.headers);
    expect(headers.get('authorization')).toBe(`Bearer ${apiKey}`);
    expect(headers.get('content-type')).toBe('application/json');

    const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
    expect(body.model).toBe(DEFAULT_GROQ_MODEL);
    expect(body).not.toHaveProperty('tools');
    expect(body).not.toHaveProperty('tool_choice');
    expect(body).not.toHaveProperty('functions');
    expect(body.response_format).toEqual({ type: 'json_object' });
  });

  it.each([401, 403, 429, 500])(
    'throws sanitized error without API key on HTTP %i and does not retry',
    async (status) => {
      const fetchMock = vi
        .fn<typeof fetch>()
        .mockResolvedValueOnce(textResponse(`upstream error with ${apiKey}`, status));

      const provider = new GroqExplanationProvider({
        apiKey,
        fetchFn: fetchMock,
      });

      const err = await provider.explainScan(sampleInput).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(Error);
      expect((err as Error).message).not.toContain(apiKey);
      expect(fetchMock).toHaveBeenCalledTimes(1);
    },
  );

  it('throws sanitized error without API key on network failure and does not retry', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockRejectedValueOnce(new Error(`ETIMEDOUT bearer=${apiKey}`));

    const provider = new GroqExplanationProvider({
      apiKey,
      fetchFn: fetchMock,
    });

    const err = await provider.explainScan(sampleInput).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(Error);
    expect((err as Error).message).not.toContain(apiKey);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('distinguishes internal timeout (AIProviderTimeoutError) from external AbortSignal (AbortError)', async () => {
    const hangingFetch: typeof fetch = (_url, init) =>
      new Promise((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => {
          const abortErr = new Error('Aborted');
          abortErr.name = 'AbortError';
          reject(abortErr);
        });
      });

    vi.useFakeTimers();
    try {
      const timeoutProvider = new GroqExplanationProvider({
        apiKey,
        timeoutMs: 500,
        fetchFn: hangingFetch,
      });

      const timeoutPromise = timeoutProvider
        .explainScan(sampleInput)
        .catch((e: unknown) => e);
      await vi.advanceTimersByTimeAsync(500);
      const timeoutErr = await timeoutPromise;
      expect(timeoutErr).toBeInstanceOf(Error);
      expect((timeoutErr as Error).name).toBe('AIProviderTimeoutError');
    } finally {
      vi.useRealTimers();
    }

    const externalController = new AbortController();
    const abortProvider = new GroqExplanationProvider({
      apiKey,
      timeoutMs: 5000,
      fetchFn: hangingFetch,
    });

    const pending = abortProvider.explainScan(sampleInput, externalController.signal);
    externalController.abort();
    const abortErr = await pending.catch((e: unknown) => e);
    expect(abortErr).toBeInstanceOf(Error);
    expect((abortErr as Error).name).toBe('AbortError');
  });

  it('rejects immediately when given a pre-aborted AbortSignal', async () => {
    const fetchMock = vi.fn<typeof fetch>();
    const provider = new GroqExplanationProvider({
      apiKey,
      fetchFn: fetchMock,
    });

    const controller = new AbortController();
    controller.abort();

    const err = await provider
      .explainScan(sampleInput, controller.signal)
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(Error);
    expect((err as Error).name).toBe('AbortError');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('rejects malformed JSON, unexpected envelopes, strict schema violations, and oversized responses', async () => {
    // 1. Malformed JSON envelope
    const malformedProvider = new GroqExplanationProvider({
      apiKey,
      fetchFn: vi.fn<typeof fetch>().mockResolvedValueOnce(textResponse('{not-json', 200)),
    });
    await expect(malformedProvider.explainScan(sampleInput)).rejects.toThrow();

    // 2. Unexpected envelope (missing choices)
    const emptyEnvelopeProvider = new GroqExplanationProvider({
      apiKey,
      fetchFn: vi.fn<typeof fetch>().mockResolvedValueOnce(jsonResponse({ choices: [] })),
    });
    await expect(emptyEnvelopeProvider.explainScan(sampleInput)).rejects.toThrow();

    // 3. Extra verdict/riskLevel fields rejected by strict schema
    const extraFieldsProvider = new GroqExplanationProvider({
      apiKey,
      fetchFn: vi.fn<typeof fetch>().mockResolvedValueOnce(
        jsonResponse({
          choices: [
            {
              finish_reason: 'stop',
              message: {
                content: JSON.stringify({
                  ...validStructuredOutput,
                  verdict: 'SAFE',
                  riskLevel: 'LOW',
                }),
              },
            },
          ],
        }),
      ),
    });
    await expect(extraFieldsProvider.explainScan(sampleInput)).rejects.toThrow(
      /invalid structured output/i,
    );

    // 4. Oversized response rejected before parsing
    const oversizedProvider = new GroqExplanationProvider({
      apiKey,
      maxResponseBytes: 64,
      fetchFn: vi
        .fn<typeof fetch>()
        .mockResolvedValueOnce(textResponse('x'.repeat(200), 200)),
    });
    await expect(oversizedProvider.explainScan(sampleInput)).rejects.toThrow(/size|limit|bytes/i);
  });

  it('rejects missing, null, and non-stop finish_reason values before parsing', async () => {
    for (const finishReason of [undefined, null, 'length', 'content_filter', 'tool_calls']) {
      const provider = new GroqExplanationProvider({
        apiKey,
        fetchFn: vi.fn<typeof fetch>().mockResolvedValueOnce(
          jsonResponse({
            choices: [
              {
                ...(finishReason !== undefined ? { finish_reason: finishReason } : {}),
                message: {
                  content: JSON.stringify(validStructuredOutput),
                },
              },
            ],
          }),
        ),
      });
      await expect(provider.explainScan(sampleInput)).rejects.toThrow(/stop/);
    }
  });

  it('classifies internal timeout and external cancellation (string/Error/precedence) during body streaming', async () => {
    // 1. Internal timeout during streaming
    vi.useFakeTimers();
    try {
      const streamTimeoutProvider = new GroqExplanationProvider({
        apiKey,
        timeoutMs: 500,
        fetchFn: async (_url, init) => streamingAbortableResponse(init?.signal).response,
      });

      const pending = streamTimeoutProvider
        .explainScan(sampleInput)
        .catch((e: unknown) => e);
      await vi.advanceTimersByTimeAsync(500);
      const err = await pending;
      expect(err).toBeInstanceOf(Error);
      expect((err as Error).name).toBe('AIProviderTimeoutError');
    } finally {
      vi.useRealTimers();
    }

    // 2. External cancellation during streaming with custom string reason
    const stringController = new AbortController();
    const stringProvider = new GroqExplanationProvider({
      apiKey,
      timeoutMs: 5000,
      fetchFn: async (_url, init) => streamingAbortableResponse(init?.signal).response,
    });
    const stringPending = stringProvider
      .explainScan(sampleInput, stringController.signal)
      .catch((e: unknown) => e);
    await Promise.resolve();
    stringController.abort('user cancelled request');
    const stringErr = await stringPending;
    expect(stringErr).toBeInstanceOf(Error);
    expect((stringErr as Error).name).toBe('AbortError');

    // 3. External cancellation during streaming with Error reason
    const errController = new AbortController();
    const errProvider = new GroqExplanationProvider({
      apiKey,
      timeoutMs: 5000,
      fetchFn: async (_url, init) => streamingAbortableResponse(init?.signal).response,
    });
    const errPending = errProvider
      .explainScan(sampleInput, errController.signal)
      .catch((e: unknown) => e);
    await Promise.resolve();
    errController.abort(new Error('socket closed by caller'));
    const customErr = await errPending;
    expect(customErr).toBeInstanceOf(Error);
    expect((customErr as Error).name).toBe('AbortError');

    // 4. External cancellation takes precedence over timeout
    vi.useFakeTimers();
    try {
      const raceController = new AbortController();
      const raceProvider = new GroqExplanationProvider({
        apiKey,
        timeoutMs: 500,
        fetchFn: async (_url, init) => streamingAbortableResponse(init?.signal).response,
      });
      const racePending = raceProvider
        .explainScan(sampleInput, raceController.signal)
        .catch((e: unknown) => e);
      raceController.abort('caller cancelled first');
      await vi.advanceTimersByTimeAsync(500);
      const raceErr = await racePending;
      expect(raceErr).toBeInstanceOf(Error);
      expect((raceErr as Error).name).toBe('AbortError');
    } finally {
      vi.useRealTimers();
    }
  });
});
