import { describe, expect, it, vi } from 'vitest';
import type { ProviderResult } from '../../src/domain/threat/threat.types.js';
import type { ThreatIntelProvider } from '../../src/domain/threat/threatProvider.interface.js';
import { UrlValidationError } from '../../src/domain/threat/urlValidator.js';
import { MockThreatIntelProvider } from '../../src/services/threat/mockThreatProvider.js';
import {
  DEFAULT_MAX_CONCURRENCY,
  DEFAULT_MAX_PROVIDERS,
  DEFAULT_PROVIDER_TIMEOUT_MS,
  UrlScanService,
} from '../../src/services/threat/urlScan.service.js';

const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

describe('UrlScanService orchestration', () => {
  it('completes a successful SAFE URL scan using an injected provider', async () => {
    const provider = new MockThreatIntelProvider({
      defaultScenario: 'SAFE_CLEAN',
    });
    const service = new UrlScanService({ provider });

    const result = await service.scanUrl({ url: 'https://Example.COM./docs' });

    expect(result.scanType).toBe('URL');
    expect(result.verdict).toBe('SAFE');
    expect(result.assessmentLevel).toBe('HIGH_COVERAGE');
    expect(result.appliedRules).toContain('SAFE_MINIMUM_EVIDENCE_MET');
    expect(result.target.hostname).toBe('example.com');
    expect(result.target.sanitizedUrl).toBe('https://example.com/docs');
    expect(result.scanId).toMatch(UUID_REGEX);
    expect(Number.isNaN(Date.parse(result.createdAt))).toBe(false);
  });

  it('submits sanitizedUrl (never raw or unredacted URL) to the provider while preserving path and harmless query params', async () => {
    const analyzeUrl = vi.fn<ThreatIntelProvider['analyzeUrl']>(async () => ({
      providerName: 'spy-provider',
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
    }));
    const service = new UrlScanService({
      provider: { name: 'spy-provider', analyzeUrl },
    });

    await service.scanUrl({
      url: 'https://Example.COM/oauth/cb?token=topsecret123&page=2#access_token=fragsecret',
    });

    expect(analyzeUrl).toHaveBeenCalledTimes(1);
    const submitted = analyzeUrl.mock.calls[0]?.[0];
    expect(submitted).toEqual({
      sanitizedUrl: 'https://example.com/oauth/cb?token=%5BREDACTED%5D&page=2',
      hostname: 'example.com',
    });
    expect(JSON.stringify(submitted)).not.toContain('topsecret123');
    expect(JSON.stringify(submitted)).not.toContain('fragsecret');
  });

  it('returns MALICIOUS for malicious provider results', async () => {
    const provider = new MockThreatIntelProvider({
      defaultScenario: 'MALICIOUS_STRONG',
    });
    const service = new UrlScanService({ provider });

    const result = await service.scanUrl({ url: 'https://evil.example/login' });

    expect(result.verdict).toBe('MALICIOUS');
    expect(result.appliedRules).toContain('STRONG_MALICIOUS_EVIDENCE');
  });

  it('returns SUSPICIOUS for suspicious provider results', async () => {
    const provider = new MockThreatIntelProvider({
      defaultScenario: 'SUSPICIOUS_LOW',
    });
    const service = new UrlScanService({ provider });

    const result = await service.scanUrl({ url: 'https://suspect.example/' });

    expect(result.verdict).toBe('SUSPICIOUS');
    expect(result.appliedRules).toContain('SUSPICIOUS_INDICATORS_PRESENT');
  });

  it('returns INCONCLUSIVE for low-coverage provider results', async () => {
    const provider = new MockThreatIntelProvider({
      defaultScenario: 'LOW_COVERAGE_EMPTY',
    });
    const service = new UrlScanService({ provider });

    const result = await service.scanUrl({ url: 'https://new.example/' });

    expect(result.verdict).toBe('INCONCLUSIVE');
    expect(result.appliedRules).toContain('INSUFFICIENT_ENGINE_COVERAGE');
  });

  it.each([
    { label: 'empty URL', url: '   ', code: 'EMPTY_URL' },
    { label: 'malformed URL', url: 'not-a-valid-url', code: 'MALFORMED_URL' },
    {
      label: 'unsupported scheme',
      url: 'javascript:alert(1)',
      code: 'UNSUPPORTED_SCHEME',
    },
    {
      label: 'embedded credentials',
      url: 'https://user:pass@example.com/auth',
      code: 'EMBEDDED_CREDENTIALS',
    },
    {
      label: 'private IPv4',
      url: 'http://127.0.0.1:8080/admin',
      code: 'SSRF_BLOCKED_DESTINATION',
    },
    {
      label: 'cloud metadata IPv4',
      url: 'http://169.254.169.254/latest/meta-data/',
      code: 'SSRF_BLOCKED_DESTINATION',
    },
    {
      label: 'blocked NAT64 IPv6',
      url: 'http://[64:ff9b::1]/',
      code: 'SSRF_BLOCKED_DESTINATION',
    },
  ])(
    'rejects $label ($code) before invoking the provider',
    async ({ url, code }) => {
      const analyzeUrl = vi.fn<ThreatIntelProvider['analyzeUrl']>();
      const provider: ThreatIntelProvider = {
        name: 'spy-provider',
        analyzeUrl,
      };
      const service = new UrlScanService({ provider });

      await expect(service.scanUrl({ url })).rejects.toMatchObject({
        name: 'UrlValidationError',
        code,
      });
      try {
        await service.scanUrl({ url });
      } catch (err) {
        expect(err).toBeInstanceOf(UrlValidationError);
      }
      expect(analyzeUrl).not.toHaveBeenCalled();
    },
  );

  it.each([
    { scenario: 'TIMEOUT' as const, expectedStatus: 'TIMEOUT' },
    { scenario: 'UNAVAILABLE' as const, expectedStatus: 'UNAVAILABLE' },
    { scenario: 'RATE_LIMITED' as const, expectedStatus: 'RATE_LIMITED' },
    {
      scenario: 'MALFORMED_RESPONSE' as const,
      expectedStatus: 'MALFORMED_RESPONSE',
    },
  ])(
    'classifies provider $scenario response as INCONCLUSIVE (never SAFE)',
    async ({ scenario, expectedStatus }) => {
      const provider = new MockThreatIntelProvider({
        defaultScenario: scenario,
      });
      const service = new UrlScanService({ provider });

      const result = await service.scanUrl({ url: 'https://example.com/' });

      expect(result.verdict).toBe('INCONCLUSIVE');
      expect(result.appliedRules).toContain(
        'ALL_PROVIDERS_UNAVAILABLE_OR_FAILED',
      );
      expect(result.providerStatus[0]?.queryStatus).toBe(expectedStatus);
    },
  );

  it('handles unexpected provider exceptions safely as INCONCLUSIVE without leaking errors', async () => {
    const throwingProvider: ThreatIntelProvider = {
      name: 'throwing-provider',
      analyzeUrl: async () => {
        throw new Error('ECONNRESET socket hang up');
      },
    };
    const service = new UrlScanService({ provider: throwingProvider });

    const result = await service.scanUrl({ url: 'https://example.com/' });

    expect(result.verdict).toBe('INCONCLUSIVE');
    expect(result.providerStatus[0]).toEqual({
      providerName: 'throwing-provider',
      available: false,
      queryStatus: 'ERROR',
      errorCategory: 'INTERNAL_ERROR',
    });
  });

  it('generates unique scan IDs and ISO timestamps, and honors injected deterministic generators', async () => {
    const provider = new MockThreatIntelProvider({
      defaultScenario: 'SAFE_CLEAN',
    });
    const defaultService = new UrlScanService({ provider });

    const first = await defaultService.scanUrl({ url: 'https://example.com/' });
    const second = await defaultService.scanUrl({
      url: 'https://example.com/',
    });

    expect(first.scanId).toMatch(UUID_REGEX);
    expect(second.scanId).toMatch(UUID_REGEX);
    expect(first.scanId).not.toBe(second.scanId);

    const fixedDate = new Date('2026-11-30T15:00:00.000Z');
    const deterministicService = new UrlScanService({
      provider,
      now: () => fixedDate,
      generateScanId: () => 'fixed-scan-id-123',
    });
    const deterministic = await deterministicService.scanUrl({
      url: 'https://example.com/',
    });

    expect(deterministic.scanId).toBe('fixed-scan-id-123');
    expect(deterministic.createdAt).toBe('2026-11-30T15:00:00.000Z');
  });

  describe('Provider-controlled evidence sanitization', () => {
    it('redacts sensitive URLs, OAuth codes, tokens, and fragments from indicatorValue and explanation without mutating provider data or changing verdict', async () => {
      const providerPayload: ProviderResult = {
        providerName: 'echo-provider',
        available: true,
        queryStatus: 'COMPLETED',
        errorCategory: 'NONE',
        detection: {
          maliciousCount: 10,
          suspiciousCount: 0,
          harmlessCount: 60,
          undetectedCount: 0,
          totalEngines: 70,
          categories: ['phishing'],
        },
        evidence: [
          {
            source: 'echo-provider',
            origin: 'PROVIDER',
            indicatorType: 'URL',
            indicatorValue:
              'https://Example.COM/oauth?token=topsecret123&page=2#access_token=fragsecret',
            severity: 'HIGH',
            confidence: 'HIGH',
            reliability: 'MEDIUM',
            timestamp: '2026-11-30T15:00:00.000Z',
            explanation:
              'Flagged phishing redirect at https://Example.COM/oauth?token=topsecret123&code=oauth_secret_999&page=2#access_token=fragsecret during crawl.',
          },
          {
            source: 'echo-provider',
            origin: 'PROVIDER',
            indicatorType: 'PARAM',
            indicatorValue: 'code=oauth_secret_999',
            severity: 'MEDIUM',
            confidence: 'MEDIUM',
            reliability: 'MEDIUM',
            timestamp: '2026-11-30T15:00:00.000Z',
            explanation:
              'Embedded OAuth callback https://other.example/cb?code=oauth_secret_999&view=compact#access_token=fragsecret2 detected in feed.',
          },
        ],
      };
      const payloadSnapshot = structuredClone(providerPayload);

      const service = new UrlScanService({
        provider: {
          name: 'echo-provider',
          analyzeUrl: async () => providerPayload,
        },
      });

      const result = await service.scanUrl({
        url: 'https://Example.COM/oauth?token=topsecret123&page=2#access_token=fragsecret',
      });
      const serialized = JSON.stringify(result);

      expect(result.verdict).toBe('MALICIOUS');
      expect(result.evidenceSummary).toHaveLength(2);
      expect(result.evidenceSummary[0]?.indicatorValue).toBe(
        'https://example.com/oauth?token=%5BREDACTED%5D&page=2',
      );
      expect(result.evidenceSummary[0]?.explanation).toContain('page=2');
      expect(result.evidenceSummary[1]?.explanation).toContain('view=compact');
      expect(serialized).not.toContain('topsecret123');
      expect(serialized).not.toContain('oauth_secret_999');
      expect(serialized).not.toContain('fragsecret');
      expect(serialized).not.toContain('fragsecret2');
      expect(serialized).not.toContain('#');
      expect(providerPayload).toEqual(payloadSnapshot);
    });
  });

  describe('External cancellation vs. internal provider timeout', () => {
    it('rejects immediately with AbortError when external signal is already aborted before scanUrl()', async () => {
      const analyzeUrl = vi.fn<ThreatIntelProvider['analyzeUrl']>();
      const service = new UrlScanService({
        provider: { name: 'spy-provider', analyzeUrl },
      });
      const controller = new AbortController();
      controller.abort('User navigated away');

      await expect(
        service.scanUrl({ url: 'https://example.com/' }, controller.signal),
      ).rejects.toMatchObject({
        name: 'AbortError',
      });
      expect(analyzeUrl).not.toHaveBeenCalled();
    });

    it('rejects with AbortError and aborts internal controller when external signal aborts mid-flight', async () => {
      let internalSignal: AbortSignal | undefined;
      const service = new UrlScanService({
        provider: {
          name: 'pending-provider',
          analyzeUrl: (_input, signal) =>
            new Promise<ProviderResult>((_resolve, reject) => {
              internalSignal = signal;
              signal?.addEventListener(
                'abort',
                () => {
                  const err = new Error('Aborted');
                  err.name = 'AbortError';
                  reject(err);
                },
                { once: true },
              );
            }),
        },
        providerTimeoutMs: 5000,
      });

      const controller = new AbortController();
      const promise = service.scanUrl(
        { url: 'https://example.com/' },
        controller.signal,
      );
      controller.abort();

      await expect(promise).rejects.toMatchObject({ name: 'AbortError' });
      expect(internalSignal?.aborted).toBe(true);
    });

    it('settles promptly on external abort even when provider ignores AbortSignal and never settles', async () => {
      let internalSignal: AbortSignal | undefined;
      const service = new UrlScanService({
        provider: {
          name: 'ignoring-provider',
          analyzeUrl: (_input, signal) => {
            internalSignal = signal;
            return new Promise<ProviderResult>(() => {
              // Intentionally never settles and ignores AbortSignal
            });
          },
        },
        providerTimeoutMs: 10_000,
      });

      const controller = new AbortController();
      const start = Date.now();
      const promise = service.scanUrl(
        { url: 'https://example.com/' },
        controller.signal,
      );
      setTimeout(() => controller.abort(), 15);

      await expect(promise).rejects.toMatchObject({ name: 'AbortError' });
      expect(Date.now() - start).toBeLessThan(500);
      expect(internalSignal?.aborted).toBe(true);
    });

    it('resolves normally when provider settles before cancellation and ignores subsequent repeated aborts', async () => {
      const provider = new MockThreatIntelProvider({
        defaultScenario: 'SAFE_CLEAN',
      });
      const service = new UrlScanService({ provider });
      const controller = new AbortController();

      const result = await service.scanUrl(
        { url: 'https://example.com/' },
        controller.signal,
      );
      controller.abort();
      controller.abort();

      expect(result.verdict).toBe('SAFE');
    });

    it('handles repeated external abort calls mid-flight without duplicate settlement or unhandled rejections', async () => {
      const service = new UrlScanService({
        provider: {
          name: 'late-reject-provider',
          analyzeUrl: () =>
            new Promise<ProviderResult>((_resolve, reject) => {
              setTimeout(() => reject(new Error('late rejection')), 30);
            }),
        },
        providerTimeoutMs: 5000,
      });

      const controller = new AbortController();
      const promise = service.scanUrl(
        { url: 'https://example.com/' },
        controller.signal,
      );
      controller.abort();
      controller.abort();

      await expect(promise).rejects.toMatchObject({ name: 'AbortError' });
      await new Promise((resolve) => setTimeout(resolve, 45));
    });

    it('keeps internal provider timeout distinct from external cancellation (returns INCONCLUSIVE TIMEOUT)', async () => {
      let observedSignal: AbortSignal | undefined;
      const service = new UrlScanService({
        provider: {
          name: 'slow-provider',
          analyzeUrl: (_input, signal) =>
            new Promise<ProviderResult>((_resolve, reject) => {
              observedSignal = signal;
              signal?.addEventListener(
                'abort',
                () => {
                  const err = new Error('Aborted');
                  err.name = 'AbortError';
                  reject(err);
                },
                { once: true },
              );
            }),
        },
        providerTimeoutMs: 20,
      });

      const result = await service.scanUrl({ url: 'https://example.com/' });

      expect(observedSignal?.aborted).toBe(true);
      expect(result.verdict).toBe('INCONCLUSIVE');
      expect(result.providerStatus[0]).toEqual({
        providerName: 'slow-provider',
        available: false,
        queryStatus: 'TIMEOUT',
        errorCategory: 'TIMEOUT',
      });
    });
  });

  describe('Runtime provider response validation', () => {
    it.each([
      { label: 'null', payload: null },
      { label: 'undefined', payload: undefined },
      { label: 'empty object', payload: {} },
      {
        label: 'missing providerName',
        payload: {
          available: false,
          queryStatus: 'UNAVAILABLE',
          errorCategory: 'UNAVAILABLE',
          evidence: [],
        },
      },
      {
        label: 'non-string providerName',
        payload: {
          providerName: 123,
          available: false,
          queryStatus: 'UNAVAILABLE',
          errorCategory: 'UNAVAILABLE',
          evidence: [],
        },
      },
      {
        label: 'missing evidence array',
        payload: {
          providerName: 'bad-provider',
          available: false,
          queryStatus: 'UNAVAILABLE',
          errorCategory: 'UNAVAILABLE',
        },
      },
      {
        label: 'invalid evidence item',
        payload: {
          providerName: 'bad-provider',
          available: false,
          queryStatus: 'UNAVAILABLE',
          errorCategory: 'UNAVAILABLE',
          evidence: [{ severity: 'BOGUS' }],
        },
      },
      {
        label: 'invalid queryStatus',
        payload: {
          providerName: 'bad-provider',
          available: false,
          queryStatus: 'BOGUS_STATUS',
          errorCategory: 'UNAVAILABLE',
          evidence: [],
        },
      },
      {
        label: 'invalid errorCategory',
        payload: {
          providerName: 'bad-provider',
          available: false,
          queryStatus: 'UNAVAILABLE',
          errorCategory: 'BOGUS_ERROR',
          evidence: [],
        },
      },
      {
        label: 'inconsistent COMPLETED status with available=false',
        payload: {
          providerName: 'bad-provider',
          available: false,
          queryStatus: 'COMPLETED',
          errorCategory: 'NONE',
          detection: {
            maliciousCount: 0,
            suspiciousCount: 0,
            harmlessCount: 60,
            undetectedCount: 0,
            totalEngines: 60,
            categories: [],
          },
          evidence: [],
        },
      },
      {
        label: 'inconsistent UNAVAILABLE status with errorCategory=NONE',
        payload: {
          providerName: 'bad-provider',
          available: false,
          queryStatus: 'UNAVAILABLE',
          errorCategory: 'NONE',
          evidence: [],
        },
      },
      {
        label: 'malformed detection metrics (NaN)',
        payload: {
          providerName: 'bad-provider',
          available: true,
          queryStatus: 'COMPLETED',
          errorCategory: 'NONE',
          detection: {
            maliciousCount: Number.NaN,
            suspiciousCount: 0,
            harmlessCount: 60,
            undetectedCount: 0,
            totalEngines: 60,
            categories: [],
          },
          evidence: [],
        },
      },
    ])(
      'converts $label into MALFORMED_RESPONSE and INCONCLUSIVE (never SAFE)',
      async ({ payload }) => {
        const service = new UrlScanService({
          provider: {
            name: 'runtime-bad-provider',
            analyzeUrl: async () => payload as unknown as ProviderResult,
          },
        });

        const result = await service.scanUrl({ url: 'https://example.com/' });

        expect(result.verdict).toBe('INCONCLUSIVE');
        expect(result.providerStatus[0]).toEqual({
          providerName: 'runtime-bad-provider',
          available: false,
          queryStatus: 'MALFORMED_RESPONSE',
          errorCategory: 'MALFORMED_RESPONSE',
        });
      },
    );
  });

  describe('Constructor timeout validation', () => {
    it.each([Number.NaN, Number.POSITIVE_INFINITY, 0, -100])(
      'rejects invalid providerTimeoutMs (%s) with RangeError',
      (invalidTimeout) => {
        const provider = new MockThreatIntelProvider();
        expect(
          () =>
            new UrlScanService({
              provider,
              providerTimeoutMs: invalidTimeout,
            }),
        ).toThrow(RangeError);
      },
    );

    it('uses default timeout of 8000ms when omitted', () => {
      expect(DEFAULT_PROVIDER_TIMEOUT_MS).toBe(8000);
      const provider = new MockThreatIntelProvider();
      expect(() => new UrlScanService({ provider })).not.toThrow();
    });
  });

  describe('Multi-provider threat intelligence orchestration', () => {
    it('returns SAFE when all configured providers return clean high-coverage results', async () => {
      const p1 = new MockThreatIntelProvider({
        name: 'provider-1',
        defaultScenario: 'SAFE_CLEAN',
      });
      const p2 = new MockThreatIntelProvider({
        name: 'provider-2',
        defaultScenario: 'SAFE_CLEAN',
      });
      const service = new UrlScanService({ providers: [p1, p2] });

      const result = await service.scanUrl({ url: 'https://clean.example/' });

      expect(result.verdict).toBe('SAFE');
      expect(result.assessmentLevel).toBe('HIGH_COVERAGE');
      expect(result.appliedRules).toContain('SAFE_MINIMUM_EVIDENCE_MET');
      expect(result.providerStatus).toHaveLength(2);
    });

    it('returns SUSPICIOUS (CONFLICTING_PROVIDER_EVIDENCE) when one provider returns malicious and others return clean', async () => {
      const mal = new MockThreatIntelProvider({
        name: 'provider-mal',
        defaultScenario: 'MALICIOUS_STRONG',
      });
      const clean1 = new MockThreatIntelProvider({
        name: 'provider-clean-1',
        defaultScenario: 'SAFE_CLEAN',
      });
      const clean2 = new MockThreatIntelProvider({
        name: 'provider-clean-2',
        defaultScenario: 'SAFE_CLEAN',
      });
      const service = new UrlScanService({
        providers: [mal, clean1, clean2],
      });

      const result = await service.scanUrl({ url: 'https://conflict.example/' });

      expect(result.verdict).toBe('SUSPICIOUS');
      expect(result.appliedRules).toContain('CONFLICTING_PROVIDER_EVIDENCE');
    });

    it('returns SUSPICIOUS when one provider returns suspicious evidence and others return clean', async () => {
      const sus = new MockThreatIntelProvider({
        name: 'provider-sus',
        defaultScenario: 'SUSPICIOUS_LOW',
      });
      const clean = new MockThreatIntelProvider({
        name: 'provider-clean',
        defaultScenario: 'SAFE_CLEAN',
      });
      const service = new UrlScanService({ providers: [sus, clean] });

      const result = await service.scanUrl({ url: 'https://suspect.example/' });

      expect(result.verdict).toBe('SUSPICIOUS');
      expect(result.appliedRules).toContain('SUSPICIOUS_INDICATORS_PRESENT');
    });

    it('returns INCONCLUSIVE when all providers are unavailable', async () => {
      const u1 = new MockThreatIntelProvider({
        name: 'provider-u1',
        defaultScenario: 'UNAVAILABLE',
      });
      const u2 = new MockThreatIntelProvider({
        name: 'provider-u2',
        defaultScenario: 'UNAVAILABLE',
      });
      const service = new UrlScanService({ providers: [u1, u2] });

      const result = await service.scanUrl({ url: 'https://example.com/' });

      expect(result.verdict).toBe('INCONCLUSIVE');
      expect(result.appliedRules).toContain(
        'ALL_PROVIDERS_UNAVAILABLE_OR_FAILED',
      );
      expect(result.providerStatus.every((s) => !s.available)).toBe(true);
    });

    it('isolates a timed-out provider while preserving another completed clean provider (never SAFE)', async () => {
      let fastAborted = false;
      const slowProvider: ThreatIntelProvider = {
        name: 'slow-provider',
        analyzeUrl: (_input, signal) =>
          new Promise<ProviderResult>((_resolve, reject) => {
            signal?.addEventListener(
              'abort',
              () => {
                const err = new Error('Aborted');
                err.name = 'AbortError';
                reject(err);
              },
              { once: true },
            );
          }),
      };
      const fastClean: ThreatIntelProvider = {
        name: 'fast-clean',
        analyzeUrl: async (_input, signal) => {
          signal?.addEventListener('abort', () => {
            fastAborted = true;
          });
          return new MockThreatIntelProvider({
            name: 'fast-clean',
            defaultScenario: 'SAFE_CLEAN',
          }).analyzeUrl({
            sanitizedUrl: 'https://example.com/',
            hostname: 'example.com',
          });
        },
      };

      const service = new UrlScanService({
        providers: [slowProvider, fastClean],
        providerTimeoutMs: 25,
      });

      const result = await service.scanUrl({ url: 'https://example.com/' });

      expect(fastAborted).toBe(false);
      expect(result.verdict).toBe('INCONCLUSIVE');
      expect(result.appliedRules).toContain('INCOMPLETE_PROVIDER_COVERAGE');
      expect(result.providerStatus).toEqual([
        {
          providerName: 'slow-provider',
          available: false,
          queryStatus: 'TIMEOUT',
          errorCategory: 'TIMEOUT',
        },
        {
          providerName: 'fast-clean',
          available: true,
          queryStatus: 'COMPLETED',
          errorCategory: 'NONE',
        },
      ]);
    });

    it('isolates an unexpected provider exception and preserves malicious evidence from another provider', async () => {
      const throwingProvider: ThreatIntelProvider = {
        name: 'throwing-provider',
        analyzeUrl: async () => {
          throw new Error('Unexpected provider failure');
        },
      };
      const maliciousProvider = new MockThreatIntelProvider({
        name: 'malicious-provider',
        defaultScenario: 'MALICIOUS_STRONG',
      });

      const service = new UrlScanService({
        providers: [throwingProvider, maliciousProvider],
      });

      const result = await service.scanUrl({ url: 'https://evil.example/' });

      expect(result.verdict).toBe('MALICIOUS');
      expect(result.appliedRules).toContain('STRONG_MALICIOUS_EVIDENCE');
      expect(result.providerStatus[0]).toEqual({
        providerName: 'throwing-provider',
        available: false,
        queryStatus: 'ERROR',
        errorCategory: 'INTERNAL_ERROR',
      });
      expect(result.providerStatus[1]?.queryStatus).toBe('COMPLETED');
    });

    it('executes multiple providers concurrently within maxConcurrency bounds', async () => {
      let activeCount = 0;
      let maxObservedConcurrency = 0;

      const makeDelayedClean = (name: string): ThreatIntelProvider => ({
        name,
        analyzeUrl: async () => {
          activeCount += 1;
          maxObservedConcurrency = Math.max(maxObservedConcurrency, activeCount);
          await new Promise((resolve) => setTimeout(resolve, 20));
          activeCount -= 1;
          return {
            providerName: name,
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
        },
      });

      const service = new UrlScanService({
        providers: [
          makeDelayedClean('p1'),
          makeDelayedClean('p2'),
          makeDelayedClean('p3'),
          makeDelayedClean('p4'),
        ],
        maxConcurrency: 2,
      });

      const result = await service.scanUrl({ url: 'https://example.com/' });

      expect(result.verdict).toBe('SAFE');
      expect(maxObservedConcurrency).toBe(2);
      expect(result.providerStatus.map((p) => p.providerName)).toEqual([
        'p1',
        'p2',
        'p3',
        'p4',
      ]);
    });

    it('rejects duplicate provider identities via verdict engine without false SAFE or consensus', async () => {
      const p1 = new MockThreatIntelProvider({
        name: 'same-provider',
        defaultScenario: 'SAFE_CLEAN',
      });
      const p2 = new MockThreatIntelProvider({
        name: 'SAME-PROVIDER',
        defaultScenario: 'SAFE_CLEAN',
      });
      const service = new UrlScanService({ providers: [p1, p2] });

      const result = await service.scanUrl({ url: 'https://example.com/' });

      expect(result.verdict).toBe('INCONCLUSIVE');
      expect(result.appliedRules).toContain('DUPLICATE_PROVIDER_IDENTITY');
    });

    it('returns INCONCLUSIVE (NO_PROVIDER_EVIDENCE) for an empty provider collection', async () => {
      const service = new UrlScanService({ providers: [] });

      const result = await service.scanUrl({ url: 'https://example.com/' });

      expect(result.verdict).toBe('INCONCLUSIVE');
      expect(result.assessmentLevel).toBe('INSUFFICIENT_EVIDENCE');
      expect(result.appliedRules).toContain('NO_PROVIDER_EVIDENCE');
      expect(result.providerStatus).toEqual([]);
    });

    it('validates maxProviders, maxConcurrency, and mutually exclusive provider options', () => {
      expect(DEFAULT_MAX_PROVIDERS).toBe(10);
      expect(DEFAULT_MAX_CONCURRENCY).toBe(4);

      const p1 = new MockThreatIntelProvider({ name: 'p1' });
      const p2 = new MockThreatIntelProvider({ name: 'p2' });
      const p3 = new MockThreatIntelProvider({ name: 'p3' });

      expect(
        () => new UrlScanService({ provider: p1, providers: [p2] }),
      ).toThrow(RangeError);
      expect(
        () => new UrlScanService({ providers: [p1], maxProviders: 0 }),
      ).toThrow(RangeError);
      expect(
        () => new UrlScanService({ providers: [p1], maxProviders: 1.5 }),
      ).toThrow(RangeError);
      expect(
        () => new UrlScanService({ providers: [p1, p2, p3], maxProviders: 2 }),
      ).toThrow(RangeError);
      expect(
        () => new UrlScanService({ providers: [p1], maxConcurrency: 0 }),
      ).toThrow(RangeError);
    });

    it('cancels all running providers promptly on external AbortSignal without starting queued providers', async () => {
      const internalSignals: AbortSignal[] = [];
      let queuedStarted = false;

      const makeHanging = (name: string): ThreatIntelProvider => ({
        name,
        analyzeUrl: (_input, signal) => {
          if (signal) internalSignals.push(signal);
          return new Promise<ProviderResult>(() => {
            // Intentionally never settles
          });
        },
      });
      const queuedProvider: ThreatIntelProvider = {
        name: 'queued-p3',
        analyzeUrl: async () => {
          queuedStarted = true;
          return new MockThreatIntelProvider({
            name: 'queued-p3',
            defaultScenario: 'SAFE_CLEAN',
          }).analyzeUrl({
            sanitizedUrl: 'https://example.com/',
            hostname: 'example.com',
          });
        },
      };

      const service = new UrlScanService({
        providers: [makeHanging('p1'), makeHanging('p2'), queuedProvider],
        maxConcurrency: 2,
        providerTimeoutMs: 10_000,
      });

      const controller = new AbortController();
      const promise = service.scanUrl(
        { url: 'https://example.com/' },
        controller.signal,
      );
      setTimeout(() => controller.abort(), 15);

      await expect(promise).rejects.toMatchObject({ name: 'AbortError' });
      expect(internalSignals).toHaveLength(2);
      expect(internalSignals.every((s) => s.aborted)).toBe(true);
      expect(queuedStarted).toBe(false);
    });

    it.each([
      'UNAVAILABLE',
      'TIMEOUT',
      'RATE_LIMITED',
      'MALFORMED_RESPONSE',
    ] as const)(
      'ensures %s on one provider prevents SAFE even when another provider is clean',
      async (failureScenario) => {
        const clean = new MockThreatIntelProvider({
          name: 'clean-provider',
          defaultScenario: 'SAFE_CLEAN',
        });
        const failing = new MockThreatIntelProvider({
          name: 'failing-provider',
          defaultScenario: failureScenario,
        });

        const service = new UrlScanService({ providers: [clean, failing] });
        const result = await service.scanUrl({ url: 'https://example.com/' });

        expect(result.verdict).not.toBe('SAFE');
        expect(result.verdict).toBe('INCONCLUSIVE');
        expect(result.appliedRules).toContain('INCOMPLETE_PROVIDER_COVERAGE');
      },
    );
  });

  describe('Constructor provider object validation', () => {
    it.each([
      { label: 'null provider', badProvider: null },
      {
        label: 'missing provider name',
        badProvider: { analyzeUrl: async () => ({}) },
      },
      {
        label: 'empty provider name',
        badProvider: { name: '', analyzeUrl: async () => ({}) },
      },
      {
        label: 'whitespace-only provider name',
        badProvider: { name: '   \t ', analyzeUrl: async () => ({}) },
      },
      {
        label: 'non-string provider name',
        badProvider: { name: 42, analyzeUrl: async () => ({}) },
      },
      {
        label: 'missing analyzeUrl',
        badProvider: { name: 'no-fn-provider' },
      },
      {
        label: 'non-function analyzeUrl',
        badProvider: { name: 'bad-fn-provider', analyzeUrl: 'not-a-function' },
      },
    ])('rejects $label with TypeError in constructor', ({ badProvider }) => {
      expect(
        () =>
          new UrlScanService({
            provider: badProvider as unknown as ThreatIntelProvider,
          }),
      ).toThrow(TypeError);

      expect(
        () =>
          new UrlScanService({
            providers: [badProvider as unknown as ThreatIntelProvider],
          }),
      ).toThrow(TypeError);
    });

    it('accepts a valid provider with surrounding whitespace in its name and uses trimmed canonical name', async () => {
      const provider = new MockThreatIntelProvider({
        name: '  spaced-provider  ',
        defaultScenario: 'SAFE_CLEAN',
      });
      const service = new UrlScanService({ providers: [provider] });

      const result = await service.scanUrl({ url: 'https://example.com/' });

      expect(result.verdict).toBe('SAFE');
      expect(result.providerStatus[0]?.providerName).toBe('spaced-provider');
    });
  });

  describe('Provider identity spoofing prevention', () => {
    const cleanDetection = {
      maliciousCount: 0,
      suspiciousCount: 0,
      harmlessCount: 65,
      undetectedCount: 5,
      totalEngines: 70,
      categories: [],
    };

    it('accepts exact, case-insensitive, and whitespace-padded matching provider names using canonical configured name without mutating response', async () => {
      const rawResponse: ProviderResult = {
        providerName: '  provider-a  ',
        available: true,
        queryStatus: 'COMPLETED',
        errorCategory: 'NONE',
        detection: cleanDetection,
        evidence: [],
      };
      const snapshot = structuredClone(rawResponse);

      const service = new UrlScanService({
        providers: [
          {
            name: '  Provider-A ',
            analyzeUrl: async () => rawResponse,
          },
          new MockThreatIntelProvider({
            name: 'Provider-B',
            defaultScenario: 'SAFE_CLEAN',
          }),
        ],
      });

      const result = await service.scanUrl({ url: 'https://example.com/' });

      expect(result.verdict).toBe('SAFE');
      expect(result.providerStatus.map((p) => p.providerName)).toEqual([
        'Provider-A',
        'Provider-B',
      ]);
      expect(rawResponse).toEqual(snapshot);
    });

    it('rejects a provider returning another configured provider name as MALFORMED_RESPONSE (never SAFE or false consensus)', async () => {
      const spoofingProvider: ThreatIntelProvider = {
        name: 'provider-a',
        analyzeUrl: async () => ({
          providerName: 'provider-b',
          available: true,
          queryStatus: 'COMPLETED',
          errorCategory: 'NONE',
          detection: cleanDetection,
          evidence: [],
        }),
      };
      const cleanProviderB = new MockThreatIntelProvider({
        name: 'provider-b',
        defaultScenario: 'SAFE_CLEAN',
      });

      const service = new UrlScanService({
        providers: [spoofingProvider, cleanProviderB],
      });

      const result = await service.scanUrl({ url: 'https://example.com/' });

      expect(result.verdict).toBe('INCONCLUSIVE');
      expect(result.appliedRules).toContain('INCOMPLETE_PROVIDER_COVERAGE');
      expect(result.providerStatus).toEqual([
        {
          providerName: 'provider-a',
          available: false,
          queryStatus: 'MALFORMED_RESPONSE',
          errorCategory: 'MALFORMED_RESPONSE',
        },
        {
          providerName: 'provider-b',
          available: true,
          queryStatus: 'COMPLETED',
          errorCategory: 'NONE',
        },
      ]);
    });

    it('rejects a provider returning an empty providerName as MALFORMED_RESPONSE', async () => {
      const emptyNameProvider: ThreatIntelProvider = {
        name: 'provider-a',
        analyzeUrl: async () => ({
          providerName: '   ',
          available: true,
          queryStatus: 'COMPLETED',
          errorCategory: 'NONE',
          detection: cleanDetection,
          evidence: [],
        }),
      };

      const service = new UrlScanService({ providers: [emptyNameProvider] });
      const result = await service.scanUrl({ url: 'https://example.com/' });

      expect(result.verdict).toBe('INCONCLUSIVE');
      expect(result.providerStatus[0]).toEqual({
        providerName: 'provider-a',
        available: false,
        queryStatus: 'MALFORMED_RESPONSE',
        errorCategory: 'MALFORMED_RESPONSE',
      });
    });

    it('preserves MALICIOUS from a valid provider alongside a mismatched/spoofing provider', async () => {
      const spoofingProvider: ThreatIntelProvider = {
        name: 'provider-a',
        analyzeUrl: async () => ({
          providerName: 'provider-b',
          available: true,
          queryStatus: 'COMPLETED',
          errorCategory: 'NONE',
          detection: cleanDetection,
          evidence: [],
        }),
      };
      const maliciousProvider = new MockThreatIntelProvider({
        name: 'provider-b',
        defaultScenario: 'MALICIOUS_STRONG',
      });

      const service = new UrlScanService({
        providers: [spoofingProvider, maliciousProvider],
      });

      const result = await service.scanUrl({ url: 'https://evil.example/' });

      expect(result.verdict).toBe('MALICIOUS');
      expect(result.appliedRules).toContain('STRONG_MALICIOUS_EVIDENCE');
      expect(result.providerStatus[0]?.queryStatus).toBe('MALFORMED_RESPONSE');
      expect(result.providerStatus[1]?.queryStatus).toBe('COMPLETED');
    });
  });
});
