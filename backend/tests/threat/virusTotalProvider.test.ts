import { describe, expect, it, vi } from 'vitest';
import {
  ProviderQuotaCache,
  QuotaCachedThreatProvider,
} from '../../src/services/threat/providerQuotaCache.js';
import {
  encodeVirusTotalUrlId,
  VirusTotalProvider,
} from '../../src/services/threat/virusTotalProvider.js';

const NOW = new Date('2026-11-30T14:00:00.000Z');
const TEST_API_KEY = 'vt-secret-api-key-12345';

function makeJsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('VirusTotalProvider', () => {
  it('encodes sanitized URLs to unpadded base64url identifiers and sends read-only GET with x-apikey', async () => {
    const expectedUrl = 'https://example.com/login?token=%5BREDACTED%5D';
    const expectedId = Buffer.from(expectedUrl, 'utf8').toString('base64url');
    expect(encodeVirusTotalUrlId(expectedUrl)).toBe(expectedId);
    expect(expectedId).not.toContain('=');

    const fetchFn = vi.fn<typeof fetch>(async () =>
      makeJsonResponse(200, {
        data: {
          attributes: {
            last_analysis_stats: {
              malicious: 0,
              suspicious: 0,
              harmless: 65,
              undetected: 5,
              timeout: 2,
            },
            categories: {
              Forcepoint: 'business',
              BitDefender: 'business',
            },
          },
        },
      }),
    );

    const provider = new VirusTotalProvider({
      apiKey: TEST_API_KEY,
      fetchFn,
      now: () => NOW,
    });

    const result = await provider.analyzeUrl({
      sanitizedUrl: expectedUrl,
      hostname: 'example.com',
    });

    expect(fetchFn).toHaveBeenCalledTimes(1);
    const [calledUrl, init] = fetchFn.mock.calls[0]!;
    expect(calledUrl).toBe(
      `https://www.virustotal.com/api/v3/urls/${expectedId}`,
    );
    expect(init?.method).toBe('GET');
    expect((init?.headers as Record<string, string>)['x-apikey']).toBe(
      TEST_API_KEY,
    );

    expect(result).toEqual({
      providerName: 'virustotal',
      available: true,
      queryStatus: 'COMPLETED',
      errorCategory: 'NONE',
      detection: {
        maliciousCount: 0,
        suspiciousCount: 0,
        harmlessCount: 65,
        undetectedCount: 7,
        totalEngines: 72,
        categories: ['business'],
      },
      evidence: [],
    });
  });

  it('normalizes malicious detections and sanitizes evidence without exposing API key', async () => {
    const fetchFn = vi.fn<typeof fetch>(async () =>
      makeJsonResponse(200, {
        data: {
          attributes: {
            last_analysis_stats: {
              malicious: 12,
              suspicious: 2,
              harmless: 50,
              undetected: 6,
            },
            categories: {
              VendorA: `phishing ${TEST_API_KEY} https://bad.example/cb?token=secret123#access_token=frag`,
            },
          },
        },
      }),
    );

    const provider = new VirusTotalProvider({
      apiKey: TEST_API_KEY,
      fetchFn,
      now: () => NOW,
    });

    const result = await provider.analyzeUrl({
      sanitizedUrl: 'https://bad.example/cb?token=%5BREDACTED%5D',
      hostname: 'bad.example',
    });
    const serialized = JSON.stringify(result);

    expect(result.queryStatus).toBe('COMPLETED');
    expect(result.detection).toEqual({
      maliciousCount: 12,
      suspiciousCount: 2,
      harmlessCount: 50,
      undetectedCount: 6,
      totalEngines: 70,
      categories: [
        'phishing [REDACTED] https://bad.example/cb?token=%5BREDACTED%5D',
      ],
    });
    expect(result.evidence).toHaveLength(1);
    expect(result.evidence[0]).toMatchObject({
      source: 'virustotal',
      origin: 'PROVIDER',
      indicatorType: 'URL',
      indicatorValue: 'bad.example',
      severity: 'HIGH',
      confidence: 'HIGH',
      reliability: 'MEDIUM',
      timestamp: NOW.toISOString(),
    });
    expect(serialized).not.toContain(TEST_API_KEY);
    expect(serialized).not.toContain('secret123');
    expect(serialized).not.toContain('#');
  });

  it('maps 404 to COMPLETED with zero engine coverage (never implies SAFE)', async () => {
    const fetchFn = vi.fn<typeof fetch>(async () =>
      makeJsonResponse(404, { error: { code: 'NotFoundError' } }),
    );
    const provider = new VirusTotalProvider({
      apiKey: TEST_API_KEY,
      fetchFn,
    });

    const result = await provider.analyzeUrl({
      sanitizedUrl: 'https://unseen.example/',
      hostname: 'unseen.example',
    });

    expect(result).toEqual({
      providerName: 'virustotal',
      available: true,
      queryStatus: 'COMPLETED',
      errorCategory: 'NONE',
      detection: {
        maliciousCount: 0,
        suspiciousCount: 0,
        harmlessCount: 0,
        undetectedCount: 0,
        totalEngines: 0,
        categories: [],
      },
      evidence: [],
    });
    // Only 1 GET call, no POST submission
    expect(fetchFn).toHaveBeenCalledTimes(1);
    expect(fetchFn.mock.calls[0]?.[1]?.method).toBe('GET');
  });

  it('maps HTTP 429 to RATE_LIMITED', async () => {
    const fetchFn = vi.fn<typeof fetch>(async () =>
      makeJsonResponse(429, { error: { code: 'QuotaExceededError' } }),
    );
    const provider = new VirusTotalProvider({
      apiKey: TEST_API_KEY,
      fetchFn,
    });

    const result = await provider.analyzeUrl({
      sanitizedUrl: 'https://example.com/',
      hostname: 'example.com',
    });

    expect(result).toEqual({
      providerName: 'virustotal',
      available: false,
      queryStatus: 'RATE_LIMITED',
      errorCategory: 'RATE_LIMITED',
      evidence: [],
    });
  });

  it.each([401, 403, 500, 503])(
    'maps HTTP %i to UNAVAILABLE without exposing API key',
    async (status) => {
      const fetchFn = vi.fn<typeof fetch>(async () =>
        makeJsonResponse(status, { message: `Failed with ${TEST_API_KEY}` }),
      );
      const provider = new VirusTotalProvider({
        apiKey: TEST_API_KEY,
        fetchFn,
      });

      const result = await provider.analyzeUrl({
        sanitizedUrl: 'https://example.com/',
        hostname: 'example.com',
      });

      expect(result).toEqual({
        providerName: 'virustotal',
        available: false,
        queryStatus: 'UNAVAILABLE',
        errorCategory: 'UNAVAILABLE',
        evidence: [],
      });
      expect(JSON.stringify(result)).not.toContain(TEST_API_KEY);
    },
  );

  it('maps network errors to UNAVAILABLE and AbortError to TIMEOUT', async () => {
    const networkFailProvider = new VirusTotalProvider({
      apiKey: TEST_API_KEY,
      fetchFn: async () => {
        throw new Error(`ECONNREFUSED ${TEST_API_KEY}`);
      },
    });
    const netRes = await networkFailProvider.analyzeUrl({
      sanitizedUrl: 'https://example.com/',
      hostname: 'example.com',
    });
    expect(netRes.queryStatus).toBe('UNAVAILABLE');
    expect(JSON.stringify(netRes)).not.toContain(TEST_API_KEY);

    const abortProvider = new VirusTotalProvider({
      apiKey: TEST_API_KEY,
      fetchFn: async () => {
        const err = new Error('Aborted');
        err.name = 'AbortError';
        throw err;
      },
    });
    const controller = new AbortController();
    const timeoutRes = await abortProvider.analyzeUrl(
      { sanitizedUrl: 'https://example.com/', hostname: 'example.com' },
      controller.signal,
    );
    expect(timeoutRes.queryStatus).toBe('TIMEOUT');
  });

  it('maps invalid JSON and malformed statistics to MALFORMED_RESPONSE', async () => {
    const badJsonProvider = new VirusTotalProvider({
      apiKey: TEST_API_KEY,
      fetchFn: async () =>
        new Response('not-json{', {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
    });
    expect(
      (
        await badJsonProvider.analyzeUrl({
          sanitizedUrl: 'https://example.com/',
          hostname: 'example.com',
        })
      ).queryStatus,
    ).toBe('MALFORMED_RESPONSE');

    const badStatsProvider = new VirusTotalProvider({
      apiKey: TEST_API_KEY,
      fetchFn: async () =>
        makeJsonResponse(200, {
          data: {
            attributes: {
              last_analysis_stats: {
                malicious: -1,
                suspicious: 0,
                harmless: 10,
                undetected: 0,
              },
            },
          },
        }),
    });
    expect(
      (
        await badStatsProvider.analyzeUrl({
          sanitizedUrl: 'https://example.com/',
          hostname: 'example.com',
        })
      ).queryStatus,
    ).toBe('MALFORMED_RESPONSE');
  });

  it('integrates cleanly with QuotaCachedThreatProvider', async () => {
    const fetchFn = vi.fn<typeof fetch>(async () =>
      makeJsonResponse(200, {
        data: {
          attributes: {
            last_analysis_stats: {
              malicious: 0,
              suspicious: 0,
              harmless: 60,
              undetected: 5,
            },
          },
        },
      }),
    );

    const vt = new VirusTotalProvider({ apiKey: TEST_API_KEY, fetchFn });
    const cached = new QuotaCachedThreatProvider(
      vt,
      new ProviderQuotaCache({ rpmLimit: 3, dailyLimit: 400 }),
    );

    const input = {
      sanitizedUrl: 'https://cached-vt.example/',
      hostname: 'cached-vt.example',
    };
    const r1 = await cached.analyzeUrl(input);
    const r2 = await cached.analyzeUrl(input);

    expect(r1.queryStatus).toBe('COMPLETED');
    expect(r2.queryStatus).toBe('COMPLETED');
    expect(fetchFn).toHaveBeenCalledTimes(1);
  });
});
