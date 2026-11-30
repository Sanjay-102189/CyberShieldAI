import { describe, expect, it, vi } from 'vitest';
import type { ThreatIntelProvider } from '../../src/domain/threat/threatProvider.interface.js';
import { MessageScanService } from '../../src/services/threat/messageScan.service.js';
import { UrlScanService } from '../../src/services/threat/urlScan.service.js';

describe('MessageScanService', () => {
  const fixedNow = () => new Date('2026-11-30T15:00:00.000Z');

  it('returns INCONCLUSIVE with INSUFFICIENT_EVIDENCE for benign URL-less messages', async () => {
    const urlScanSpy = vi.fn();
    const service = new MessageScanService({
      urlScanService: { scanUrl: urlScanSpy },
      now: fixedNow,
    });

    const result = await service.scanMessage({
      message: 'Hey, are we still meeting at 3pm today?',
      channel: 'chat',
    });

    expect(result.scanType).toBe('MESSAGE');
    expect(result.verdict).toBe('INCONCLUSIVE');
    expect(result.assessmentLevel).toBe('INSUFFICIENT_EVIDENCE');
    expect(result.appliedRules).toContain('MESSAGE_NO_URLS_OR_INDICATORS');
    expect(result.explanation).toContain('absence of detected indicators does not establish');
    expect(result.messageSummary).toEqual({
      channel: 'chat',
      characterLength: 39,
      extractedUrlCount: 0,
      scannedUrlCount: 0,
      malformedOrBlockedUrlCount: 0,
      detectedCategories: [],
    });
    expect(urlScanSpy).not.toHaveBeenCalled();
  });

  it('returns SAFE when all extracted URLs (<= 3) are SAFE and no phishing signals exist', async () => {
    const cleanProvider: ThreatIntelProvider = {
      name: 'virustotal',
      analyzeUrl: async () => ({
        providerName: 'virustotal',
        available: true,
        queryStatus: 'COMPLETED',
        errorCategory: 'NONE',
        detection: {
          maliciousCount: 0,
          suspiciousCount: 0,
          harmlessCount: 60,
          undetectedCount: 10,
          totalEngines: 70,
          categories: [],
        },
        evidence: [],
      }),
    };
    const urlScanService = new UrlScanService({
      providers: [cleanProvider],
      now: fixedNow,
    });
    const service = new MessageScanService({ urlScanService, now: fixedNow });

    const result = await service.scanMessage({
      message: 'Documentation is available at https://docs.example.com and https://guide.example.org.',
      channel: 'email',
    });

    expect(result.verdict).toBe('SAFE');
    expect(result.assessmentLevel).toBe('HIGH_COVERAGE');
    expect(result.appliedRules).toContain('MESSAGE_ALL_URLS_SAFE');
    expect(result.messageSummary.scannedUrlCount).toBe(2);
    expect(result.providerStatus).toHaveLength(2);
  });

  it('evaluates every URL independently and never merges raw detection counts across URLs', async () => {
    // Each URL has 2 malicious engines (< threshold 3 -> SUSPICIOUS, not MALICIOUS).
    // Merging counts across 2 URLs would falsely yield 4 >= 3 -> MALICIOUS.
    const twoEngineProvider: ThreatIntelProvider = {
      name: 'virustotal',
      analyzeUrl: async () => ({
        providerName: 'virustotal',
        available: true,
        queryStatus: 'COMPLETED',
        errorCategory: 'NONE',
        detection: {
          maliciousCount: 2,
          suspiciousCount: 0,
          harmlessCount: 60,
          undetectedCount: 8,
          totalEngines: 70,
          categories: [],
        },
        evidence: [],
      }),
    };
    const urlScanService = new UrlScanService({
      providers: [twoEngineProvider],
      now: fixedNow,
    });
    const service = new MessageScanService({ urlScanService, now: fixedNow });

    const result = await service.scanMessage({
      message: 'Links: https://a.example.com and https://b.example.com',
    });

    expect(result.verdict).toBe('SUSPICIOUS');
    expect(result.verdict).not.toBe('MALICIOUS');
  });

  it('handles mixed SAFE + unavailable URLs as INCONCLUSIVE and preserves partial provider outcomes', async () => {
    let callCount = 0;
    const mixedProvider: ThreatIntelProvider = {
      name: 'virustotal',
      analyzeUrl: async () => {
        callCount += 1;
        if (callCount === 1) {
          return {
            providerName: 'virustotal',
            available: true,
            queryStatus: 'COMPLETED',
            errorCategory: 'NONE',
            detection: {
              maliciousCount: 0,
              suspiciousCount: 0,
              harmlessCount: 60,
              undetectedCount: 10,
              totalEngines: 70,
              categories: [],
            },
            evidence: [],
          };
        }
        return {
          providerName: 'virustotal',
          available: false,
          queryStatus: 'UNAVAILABLE',
          errorCategory: 'UNAVAILABLE',
          evidence: [],
        };
      },
    };
    const urlScanService = new UrlScanService({
      providers: [mixedProvider],
      now: fixedNow,
    });
    const service = new MessageScanService({ urlScanService, now: fixedNow });

    const result = await service.scanMessage({
      message: 'Check https://clean.example.com and https://unknown.example.com',
    });

    expect(result.verdict).toBe('INCONCLUSIVE');
    expect(result.assessmentLevel).toBe('INSUFFICIENT_EVIDENCE');
    expect(result.providerStatus).toHaveLength(2);
    expect(result.providerStatus[0]?.queryStatus).toBe('COMPLETED');
    expect(result.providerStatus[1]?.queryStatus).toBe('UNAVAILABLE');
  });

  it('returns MALICIOUS when any URL is MALICIOUS even with mixed SAFE/unavailable URLs, keeping assessmentLevel separate', async () => {
    let callCount = 0;
    const provider: ThreatIntelProvider = {
      name: 'virustotal',
      analyzeUrl: async () => {
        callCount += 1;
        if (callCount === 1) {
          return {
            providerName: 'virustotal',
            available: true,
            queryStatus: 'COMPLETED',
            errorCategory: 'NONE',
            detection: {
              maliciousCount: 5,
              suspiciousCount: 1,
              harmlessCount: 10,
              undetectedCount: 0,
              totalEngines: 16, // LOW_COVERAGE (< 20 engines)
              categories: ['phishing'],
            },
            evidence: [
              {
                source: 'virustotal',
                origin: 'PROVIDER',
                indicatorType: 'URL',
                indicatorValue: 'https://evil.example.com/secret?token=abc',
                severity: 'HIGH',
                confidence: 'HIGH',
                reliability: 'MEDIUM',
                timestamp: fixedNow().toISOString(),
                explanation: 'Detected phishing on https://evil.example.com/secret?token=abc',
              },
            ],
          };
        }
        return {
          providerName: 'virustotal',
          available: false,
          queryStatus: 'TIMEOUT',
          errorCategory: 'TIMEOUT',
          evidence: [],
        };
      },
    };
    const urlScanService = new UrlScanService({
      providers: [provider],
      now: fixedNow,
    });
    const service = new MessageScanService({ urlScanService, now: fixedNow });

    const result = await service.scanMessage({
      message: 'Visit https://evil.example.com/secret?token=abc and https://other.example.com',
    });

    expect(result.verdict).toBe('MALICIOUS');
    expect(result.assessmentLevel).toBe('INSUFFICIENT_EVIDENCE'); // NOT inflated to HIGH_COVERAGE
    expect(result.providerStatus).toHaveLength(2);
    for (const ev of result.evidenceSummary) {
      expect(ev.indicatorValue).toBeUndefined();
    }
    expect(JSON.stringify(result)).not.toContain('token=abc');
  });

  it('prevents SAFE verdict when > 3 unique URLs are truncated or malformed/SSRF URLs exist', async () => {
    const cleanProvider: ThreatIntelProvider = {
      name: 'virustotal',
      analyzeUrl: async () => ({
        providerName: 'virustotal',
        available: true,
        queryStatus: 'COMPLETED',
        errorCategory: 'NONE',
        detection: {
          maliciousCount: 0,
          suspiciousCount: 0,
          harmlessCount: 60,
          undetectedCount: 10,
          totalEngines: 70,
          categories: [],
        },
        evidence: [],
      }),
    };
    const urlScanService = new UrlScanService({
      providers: [cleanProvider],
      now: fixedNow,
    });
    const service = new MessageScanService({ urlScanService, now: fixedNow });

    const truncatedRes = await service.scanMessage({
      message:
        'https://one.example.com https://two.example.com https://three.example.com https://four.example.com',
    });
    expect(truncatedRes.verdict).toBe('INCONCLUSIVE');
    expect(truncatedRes.assessmentLevel).toBe('LOW_COVERAGE');
    expect(truncatedRes.messageSummary.scannedUrlCount).toBe(3);

    const ssrfRes = await service.scanMessage({
      message: 'https://clean.example.com and http://127.0.0.1:8080/internal',
    });
    expect(ssrfRes.verdict).toBe('SUSPICIOUS');
    expect(ssrfRes.messageSummary.malformedOrBlockedUrlCount).toBe(1);
  });

  it('scans extracted URLs sequentially and aborts before remaining URLs on cancellation', async () => {
    const controller = new AbortController();
    const scannedOrder: string[] = [];

    const service = new MessageScanService({
      urlScanService: {
        scanUrl: vi.fn(async (req) => {
          scannedOrder.push(req.url);
          if (scannedOrder.length === 1) {
            controller.abort('Client disconnected');
          }
          return {
            scanId: '11111111-2222-4333-8444-555555555555',
            scanType: 'URL',
            verdict: 'SAFE',
            assessmentLevel: 'HIGH_COVERAGE',
            target: {
              sanitizedUrl: req.url,
              hostname: 'example.com',
              originalScheme: 'https',
              port: '',
              isIpLiteral: false,
              redactedQueryParams: [],
            },
            evidenceSummary: [],
            appliedRules: [],
            explanation: 'Clean.',
            providerStatus: [],
            createdAt: fixedNow().toISOString(),
          };
        }),
      },
      now: fixedNow,
    });

    await expect(
      service.scanMessage(
        {
          message: 'https://first.example.com https://second.example.com',
        },
        controller.signal,
      ),
    ).rejects.toMatchObject({ name: 'AbortError' });

    expect(scannedOrder).toEqual(['https://first.example.com/']);
  });
});
