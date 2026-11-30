import { describe, expect, it, vi } from 'vitest';
import { parseEnv } from '../../src/config/env.js';
import type { ProviderResult } from '../../src/domain/threat/threat.types.js';
import type { ThreatIntelProvider } from '../../src/domain/threat/threatProvider.interface.js';
import {
  DEFAULT_PROVIDER_CACHE_TTL_MS,
  DEFAULT_PROVIDER_DAILY_LIMIT,
  DEFAULT_PROVIDER_RPM_LIMIT,
  ProviderQuotaCache,
  QuotaCachedThreatProvider,
} from '../../src/services/threat/providerQuotaCache.js';

function makeCompletedResult(providerName = 'test-provider'): ProviderResult {
  return {
    providerName,
    available: true,
    queryStatus: 'COMPLETED',
    errorCategory: 'NONE',
    detection: {
      maliciousCount: 0,
      suspiciousCount: 0,
      harmlessCount: 65,
      undetectedCount: 5,
      totalEngines: 70,
      categories: [],
    },
    evidence: [],
  };
}

describe('VirusTotal environment configuration', () => {
  const baseEnv = {
    MONGODB_URI: 'mongodb://localhost:27017/cybershield_test',
  };

  it('uses safe defaults with VirusTotal disabled', () => {
    const env = parseEnv(baseEnv);
    expect(env.VIRUSTOTAL_ENABLED).toBe(false);
    expect(env.VIRUSTOTAL_API_KEY).toBe('');
    expect(env.VIRUSTOTAL_ALLOW_SUBMIT).toBe(false);
    expect(env.VIRUSTOTAL_RPM_LIMIT).toBe(3);
    expect(env.VIRUSTOTAL_DAILY_LIMIT).toBe(400);
    expect(env.VIRUSTOTAL_CACHE_TTL_MS).toBe(900_000);
  });

  it('requires VIRUSTOTAL_API_KEY when VIRUSTOTAL_ENABLED is true and enforces hard upper bounds', () => {
    expect(() =>
      parseEnv({
        ...baseEnv,
        VIRUSTOTAL_ENABLED: 'true',
      }),
    ).toThrow(/VIRUSTOTAL_API_KEY/);

    expect(() =>
      parseEnv({
        ...baseEnv,
        VIRUSTOTAL_RPM_LIMIT: '4',
      }),
    ).toThrow();

    expect(() =>
      parseEnv({
        ...baseEnv,
        VIRUSTOTAL_DAILY_LIMIT: '401',
      }),
    ).toThrow();

    expect(() =>
      parseEnv({
        ...baseEnv,
        VIRUSTOTAL_CACHE_TTL_MS: '86400001',
      }),
    ).toThrow();

    expect(() =>
      parseEnv({
        ...baseEnv,
        VIRUSTOTAL_ENABLED: 'true',
        VIRUSTOTAL_API_KEY: 'vt-test-key',
        VIRUSTOTAL_RPM_LIMIT: '3',
        VIRUSTOTAL_DAILY_LIMIT: '2',
      }),
    ).toThrow(/VIRUSTOTAL_RPM_LIMIT/);

    const valid = parseEnv({
      ...baseEnv,
      VIRUSTOTAL_ENABLED: 'true',
      VIRUSTOTAL_API_KEY: 'vt-test-key',
    });
    expect(valid.VIRUSTOTAL_ENABLED).toBe(true);
    expect(valid.VIRUSTOTAL_API_KEY).toBe('vt-test-key');
  });
});

describe('ProviderQuotaCache & QuotaCachedThreatProvider', () => {
  it('enforces rolling 60-second RPM limit before invoking external provider and recovers after 60s', async () => {
    let nowMs = 1_000_000;
    const analyzeUrl = vi.fn<ThreatIntelProvider['analyzeUrl']>(async () =>
      makeCompletedResult('vt'),
    );
    const cache = new ProviderQuotaCache({
      rpmLimit: DEFAULT_PROVIDER_RPM_LIMIT,
      dailyLimit: DEFAULT_PROVIDER_DAILY_LIMIT,
      now: () => nowMs,
    });
    const provider = new QuotaCachedThreatProvider(
      { name: 'vt', analyzeUrl },
      cache,
    );

    for (let i = 1; i <= 3; i++) {
      const res = await provider.analyzeUrl({
        sanitizedUrl: `https://example.com/${i}`,
        hostname: 'example.com',
      });
      expect(res.queryStatus).toBe('COMPLETED');
    }
    expect(analyzeUrl).toHaveBeenCalledTimes(3);

    // 4th distinct URL within 60s is rejected locally as RATE_LIMITED
    const fourth = await provider.analyzeUrl({
      sanitizedUrl: 'https://example.com/4',
      hostname: 'example.com',
    });
    expect(fourth.available).toBe(false);
    expect(fourth.queryStatus).toBe('RATE_LIMITED');
    expect(fourth.errorCategory).toBe('RATE_LIMITED');
    expect(analyzeUrl).toHaveBeenCalledTimes(3);

    // Advance past 60s rolling window -> quota recovers
    nowMs += 60_001;
    const afterMinute = await provider.analyzeUrl({
      sanitizedUrl: 'https://example.com/4',
      hostname: 'example.com',
    });
    expect(afterMinute.queryStatus).toBe('COMPLETED');
    expect(analyzeUrl).toHaveBeenCalledTimes(4);
  });

  it('enforces rolling 24-hour daily limit across multiple minutes and recovers after 24h', async () => {
    let nowMs = 10_000_000;
    const analyzeUrl = vi.fn<ThreatIntelProvider['analyzeUrl']>(async () =>
      makeCompletedResult('vt'),
    );
    const cache = new ProviderQuotaCache({
      rpmLimit: 3,
      dailyLimit: 5,
      now: () => nowMs,
    });
    const provider = new QuotaCachedThreatProvider(
      { name: 'vt', analyzeUrl },
      cache,
    );

    // Minute 1: 3 requests
    for (let i = 1; i <= 3; i++) {
      await provider.analyzeUrl({
        sanitizedUrl: `https://day.example/${i}`,
        hostname: 'day.example',
      });
    }
    // Minute 2: 2 more requests (total 5 = dailyLimit)
    nowMs += 65_000;
    for (let i = 4; i <= 5; i++) {
      const res = await provider.analyzeUrl({
        sanitizedUrl: `https://day.example/${i}`,
        hostname: 'day.example',
      });
      expect(res.queryStatus).toBe('COMPLETED');
    }

    // 6th request in same 24h window -> RATE_LIMITED
    const sixth = await provider.analyzeUrl({
      sanitizedUrl: 'https://day.example/6',
      hostname: 'day.example',
    });
    expect(sixth.queryStatus).toBe('RATE_LIMITED');
    expect(analyzeUrl).toHaveBeenCalledTimes(5);

    // Advance 24h + 1ms from initial requests -> daily slots free up
    nowMs = 10_000_000 + 86_400_001;
    const nextDay = await provider.analyzeUrl({
      sanitizedUrl: 'https://day.example/6',
      hostname: 'day.example',
    });
    expect(nextDay.queryStatus).toBe('COMPLETED');
    expect(analyzeUrl).toHaveBeenCalledTimes(6);
  });

  it('serves cache hits without consuming quota and expires entries after TTL', async () => {
    let nowMs = 5_000_000;
    const analyzeUrl = vi.fn<ThreatIntelProvider['analyzeUrl']>(async () =>
      makeCompletedResult('vt'),
    );
    const cache = new ProviderQuotaCache({
      rpmLimit: 3,
      dailyLimit: 400,
      cacheTtlMs: DEFAULT_PROVIDER_CACHE_TTL_MS,
      now: () => nowMs,
    });
    const provider = new QuotaCachedThreatProvider(
      { name: 'vt', analyzeUrl },
      cache,
    );

    const input = {
      sanitizedUrl: 'https://cached.example/page',
      hostname: 'cached.example',
    };

    const first = await provider.analyzeUrl(input);
    expect(first.queryStatus).toBe('COMPLETED');
    expect(cache.getQuotaUsage()).toEqual({ minuteCount: 1, dayCount: 1 });

    // Repeat calls within TTL hit cache and do not consume quota
    nowMs += 10_000;
    const second = await provider.analyzeUrl(input);
    const third = await provider.analyzeUrl(input);
    expect(second.queryStatus).toBe('COMPLETED');
    expect(third.queryStatus).toBe('COMPLETED');
    expect(analyzeUrl).toHaveBeenCalledTimes(1);
    expect(cache.getQuotaUsage()).toEqual({ minuteCount: 1, dayCount: 1 });

    // After TTL expiration, next call invokes provider again
    nowMs += DEFAULT_PROVIDER_CACHE_TTL_MS;
    const afterExpiry = await provider.analyzeUrl(input);
    expect(afterExpiry.queryStatus).toBe('COMPLETED');
    expect(analyzeUrl).toHaveBeenCalledTimes(2);
    expect(cache.getQuotaUsage()).toEqual({ minuteCount: 1, dayCount: 2 });
  });

  it('deduplicates concurrent identical requests into one provider call and one quota slot', async () => {
    let resolveProvider!: (value: ProviderResult) => void;
    const analyzeUrl = vi.fn<ThreatIntelProvider['analyzeUrl']>(
      () =>
        new Promise<ProviderResult>((resolve) => {
          resolveProvider = resolve;
        }),
    );
    const cache = new ProviderQuotaCache({ rpmLimit: 3, dailyLimit: 400 });
    const provider = new QuotaCachedThreatProvider(
      { name: 'vt', analyzeUrl },
      cache,
    );

    const input = {
      sanitizedUrl: 'https://concurrent.example/path',
      hostname: 'concurrent.example',
    };
    const p1 = provider.analyzeUrl(input);
    const p2 = provider.analyzeUrl(input);
    const p3 = provider.analyzeUrl(input);

    expect(analyzeUrl).toHaveBeenCalledTimes(1);
    expect(cache.getQuotaUsage()).toEqual({ minuteCount: 1, dayCount: 1 });

    resolveProvider(makeCompletedResult('vt'));
    const results = await Promise.all([p1, p2, p3]);
    expect(results.every((r) => r.queryStatus === 'COMPLETED')).toBe(true);
  });

  it('does not cache failed or rejected operations so subsequent retries can succeed', async () => {
    const analyzeUrl = vi
      .fn<ThreatIntelProvider['analyzeUrl']>()
      .mockResolvedValueOnce({
        providerName: 'vt',
        available: false,
        queryStatus: 'UNAVAILABLE',
        errorCategory: 'UNAVAILABLE',
        evidence: [],
      })
      .mockRejectedValueOnce(new Error('Network glitch'))
      .mockResolvedValueOnce(makeCompletedResult('vt'));

    const cache = new ProviderQuotaCache({ rpmLimit: 3, dailyLimit: 10 });
    const provider = new QuotaCachedThreatProvider(
      { name: 'vt', analyzeUrl },
      cache,
    );
    const input = {
      sanitizedUrl: 'https://retry.example/',
      hostname: 'retry.example',
    };

    const first = await provider.analyzeUrl(input);
    expect(first.queryStatus).toBe('UNAVAILABLE');
    expect(cache.cacheSize).toBe(0);

    await expect(provider.analyzeUrl(input)).rejects.toThrow('Network glitch');
    expect(cache.cacheSize).toBe(0);

    const third = await provider.analyzeUrl(input);
    expect(third.queryStatus).toBe('COMPLETED');
    expect(cache.cacheSize).toBe(1);
    expect(analyzeUrl).toHaveBeenCalledTimes(3);
  });

  it('bounds cache memory using LRU eviction when maxCacheEntries is reached', async () => {
    let nowMs = 1_000_000;
    const analyzeUrl = vi.fn<ThreatIntelProvider['analyzeUrl']>(async () =>
      makeCompletedResult('vt'),
    );
    const cache = new ProviderQuotaCache({
      rpmLimit: 3,
      dailyLimit: 20,
      maxCacheEntries: 2,
      now: () => nowMs,
    });
    const provider = new QuotaCachedThreatProvider(
      { name: 'vt', analyzeUrl },
      cache,
    );

    await provider.analyzeUrl({
      sanitizedUrl: 'https://a.example/',
      hostname: 'a.example',
    });
    await provider.analyzeUrl({
      sanitizedUrl: 'https://b.example/',
      hostname: 'b.example',
    });
    // Access a.example so b.example becomes least recently used
    await provider.analyzeUrl({
      sanitizedUrl: 'https://a.example/',
      hostname: 'a.example',
    });
    // Adding c.example evicts b.example
    await provider.analyzeUrl({
      sanitizedUrl: 'https://c.example/',
      hostname: 'c.example',
    });

    expect(cache.cacheSize).toBe(2);
    expect(analyzeUrl).toHaveBeenCalledTimes(3);

    // a.example is still cached (no new call)
    await provider.analyzeUrl({
      sanitizedUrl: 'https://a.example/',
      hostname: 'a.example',
    });
    expect(analyzeUrl).toHaveBeenCalledTimes(3);

    // Advance past 60s rolling window so b.example miss can invoke provider
    nowMs += 60_001;
    await provider.analyzeUrl({
      sanitizedUrl: 'https://b.example/',
      hostname: 'b.example',
    });
    expect(analyzeUrl).toHaveBeenCalledTimes(4);
  });

  it('isolates caller cancellation during concurrent identical requests without cancelling other callers', async () => {
    let resolveProvider!: (value: ProviderResult) => void;
    let innerSignalAborted = false;
    const analyzeUrl = vi.fn<ThreatIntelProvider['analyzeUrl']>(
      (_input, signal) => {
        signal?.addEventListener('abort', () => {
          innerSignalAborted = true;
        });
        return new Promise<ProviderResult>((resolve) => {
          resolveProvider = resolve;
        });
      },
    );
    const cache = new ProviderQuotaCache({ rpmLimit: 3, dailyLimit: 400 });
    const provider = new QuotaCachedThreatProvider(
      { name: 'vt', analyzeUrl },
      cache,
    );

    const input = {
      sanitizedUrl: 'https://shared.example/path',
      hostname: 'shared.example',
    };
    const controllerA = new AbortController();
    const controllerB = new AbortController();

    const promiseA = provider.analyzeUrl(input, controllerA.signal);
    const promiseB = provider.analyzeUrl(input, controllerB.signal);

    controllerA.abort('Caller A cancelled');
    await expect(promiseA).rejects.toMatchObject({ name: 'AbortError' });
    expect(innerSignalAborted).toBe(false);

    resolveProvider(makeCompletedResult('vt'));
    const resB = await promiseB;
    expect(resB.queryStatus).toBe('COMPLETED');
    expect(analyzeUrl).toHaveBeenCalledTimes(1);

    // In-flight cleaned up and completed result cached
    const cachedRes = await provider.analyzeUrl(input);
    expect(cachedRes.queryStatus).toBe('COMPLETED');
    expect(analyzeUrl).toHaveBeenCalledTimes(1);
  });

  it('rejects invalid or above-maximum quota and cache configuration with RangeError', () => {
    expect(() => new ProviderQuotaCache({ rpmLimit: 0 })).toThrow(RangeError);
    expect(() => new ProviderQuotaCache({ rpmLimit: 4 })).toThrow(RangeError);
    expect(() => new ProviderQuotaCache({ dailyLimit: -1 })).toThrow(
      RangeError,
    );
    expect(() => new ProviderQuotaCache({ dailyLimit: 401 })).toThrow(
      RangeError,
    );
    expect(
      () => new ProviderQuotaCache({ rpmLimit: 3, dailyLimit: 2 }),
    ).toThrow(RangeError);
    expect(() => new ProviderQuotaCache({ cacheTtlMs: 1.5 })).toThrow(
      RangeError,
    );
    expect(() => new ProviderQuotaCache({ cacheTtlMs: 86_400_001 })).toThrow(
      RangeError,
    );
    expect(() => new ProviderQuotaCache({ maxCacheEntries: 0 })).toThrow(
      RangeError,
    );
    expect(() => new ProviderQuotaCache({ maxCacheEntries: 5001 })).toThrow(
      RangeError,
    );
  });
});
