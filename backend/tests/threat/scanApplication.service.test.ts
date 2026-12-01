import { describe, expect, it, vi } from 'vitest';
import { UrlValidationError } from '../../src/domain/threat/urlValidator.js';
import {
  ScanPersistenceError,
  type PersistScanResult,
  type ScanRepository,
} from '../../src/repositories/scan.repository.js';
import { MockThreatIntelProvider } from '../../src/services/threat/mockThreatProvider.js';
import {
  PERSISTENCE_WARNING_MESSAGE,
  ScanApplicationService,
} from '../../src/services/threat/scanApplication.service.js';
import {
  UrlScanService,
  type UrlScanOutput,
} from '../../src/services/threat/urlScan.service.js';

const NOW = new Date('2026-11-30T12:00:00.000Z');
const SCAN_ID = 'c7a6e1e0-8b2f-4b7b-9d91-3e5f8f94d1a2';

function makeRealUrlScanService(scenario: 'SAFE_CLEAN' | 'MALICIOUS_STRONG') {
  return new UrlScanService({
    provider: new MockThreatIntelProvider({
      defaultScenario: scenario,
    }),
    now: () => NOW,
    generateScanId: () => SCAN_ID,
  });
}

function makePersistResult(
  output: UrlScanOutput,
): PersistScanResult {
  const expiresAt = new Date(
    Date.parse(output.createdAt) + 90 * 86_400_000,
  ).toISOString();
  return {
    persisted: true,
    scan: {
      scanId: output.scanId,
      scanType: output.scanType,
      verdict: output.verdict,
      assessmentLevel: output.assessmentLevel,
      target: output.target,
      evidenceCount: output.evidenceSummary.length,
      providerStatus: output.providerStatus,
      appliedRules: output.appliedRules,
      explanation: output.explanation,
      createdAt: output.createdAt,
      expiresAt,
    },
  };
}

describe('ScanApplicationService', () => {
  it('executes URL scan, passes authenticated firebaseUid to repository, and returns persisted result with expiresAt', async () => {
    const urlScanService = makeRealUrlScanService('SAFE_CLEAN');
    const persistUrlScan = vi.fn<ScanRepository['persistUrlScan']>(
      async (_uid, output) => makePersistResult(output),
    );
    const appService = new ScanApplicationService({
      urlScanService,
      scanRepository: {
        persistUrlScan,
        listUserScans: vi.fn(),
        findScanWithEvidence: vi.fn(),
        deleteUserScan: vi.fn(),
        deleteAllUserScans: vi.fn(),
      },
    });

    const result = await appService.executeAndPersistUrlScan('auth-uid-123', {
      url: 'https://Example.COM/path?page=1',
    });

    expect(persistUrlScan).toHaveBeenCalledTimes(1);
    expect(persistUrlScan.mock.calls[0]?.[0]).toBe('auth-uid-123');
    expect(result.persisted).toBe(true);
    if (result.persisted) {
      expect(result.scanId).toBe(SCAN_ID);
      expect(result.verdict).toBe('SAFE');
      expect(result.target.hostname).toBe('example.com');
      expect(result.expiresAt).toBe('2027-02-28T12:00:00.000Z');
      expect('persistenceWarning' in result).toBe(false);
    }
  });

  it('returns persisted: false, preserves original verdict, omits expiresAt, and includes static warning on ScanPersistenceError', async () => {
    const urlScanService = makeRealUrlScanService('MALICIOUS_STRONG');
    const persistUrlScan = vi.fn<ScanRepository['persistUrlScan']>(async () => {
      throw new ScanPersistenceError(
        'PERSISTENCE_FAILED',
        'Failed to persist scan atomically',
      );
    });
    const appService = new ScanApplicationService({
      urlScanService,
      scanRepository: {
        persistUrlScan,
        listUserScans: vi.fn(),
        findScanWithEvidence: vi.fn(),
        deleteUserScan: vi.fn(),
        deleteAllUserScans: vi.fn(),
      },
    });

    const result = await appService.executeAndPersistUrlScan('auth-uid-123', {
      url: 'https://evil.example/login',
    });

    expect(result.persisted).toBe(false);
    expect(result.verdict).toBe('MALICIOUS');
    expect(result.scanId).toBe(SCAN_ID);
    expect('expiresAt' in result).toBe(false);
    if (!result.persisted) {
      expect(result.persistenceWarning).toBe(PERSISTENCE_WARNING_MESSAGE);
    }
  });

  it('propagates UrlValidationError unchanged without calling repository', async () => {
    const urlScanService = makeRealUrlScanService('SAFE_CLEAN');
    const persistUrlScan = vi.fn<ScanRepository['persistUrlScan']>();
    const appService = new ScanApplicationService({
      urlScanService,
      scanRepository: {
        persistUrlScan,
        listUserScans: vi.fn(),
        findScanWithEvidence: vi.fn(),
        deleteUserScan: vi.fn(),
        deleteAllUserScans: vi.fn(),
      },
    });

    await expect(
      appService.executeAndPersistUrlScan('auth-uid-123', {
        url: 'http://127.0.0.1/admin',
      }),
    ).rejects.toBeInstanceOf(UrlValidationError);
    expect(persistUrlScan).not.toHaveBeenCalled();
  });

  it('propagates unexpected repository errors instead of converting them into persisted: false', async () => {
    const urlScanService = makeRealUrlScanService('SAFE_CLEAN');
    const persistUrlScan = vi.fn<ScanRepository['persistUrlScan']>(async () => {
      throw new Error('Unexpected programming bug');
    });
    const appService = new ScanApplicationService({
      urlScanService,
      scanRepository: {
        persistUrlScan,
        listUserScans: vi.fn(),
        findScanWithEvidence: vi.fn(),
        deleteUserScan: vi.fn(),
        deleteAllUserScans: vi.fn(),
      },
    });

    await expect(
      appService.executeAndPersistUrlScan('auth-uid-123', {
        url: 'https://example.com/',
      }),
    ).rejects.toThrow('Unexpected programming bug');
  });

  it('passes external AbortSignal to UrlScanService and propagates AbortError unchanged', async () => {
    const scanUrlSpy = vi.fn<UrlScanService['scanUrl']>(
      async (_req, signal) => {
        expect(signal).toBeDefined();
        const abortErr = new Error('Cancelled');
        abortErr.name = 'AbortError';
        throw abortErr;
      },
    );
    const persistUrlScan = vi.fn<ScanRepository['persistUrlScan']>();
    const appService = new ScanApplicationService({
      urlScanService: { scanUrl: scanUrlSpy },
      scanRepository: { persistUrlScan },
    });

    const controller = new AbortController();
    await expect(
      appService.executeAndPersistUrlScan(
        'auth-uid-123',
        { url: 'https://example.com/' },
        controller.signal,
      ),
    ).rejects.toMatchObject({ name: 'AbortError' });

    expect(scanUrlSpy).toHaveBeenCalledWith(
      { url: 'https://example.com/' },
      controller.signal,
    );
    expect(persistUrlScan).not.toHaveBeenCalled();
  });

  it('prevents scan and persistence when external AbortSignal is already aborted', async () => {
    const scanUrlSpy = vi.fn<UrlScanService['scanUrl']>();
    const persistUrlScan = vi.fn<ScanRepository['persistUrlScan']>();
    const appService = new ScanApplicationService({
      urlScanService: { scanUrl: scanUrlSpy },
      scanRepository: { persistUrlScan },
    });

    const controller = new AbortController();
    controller.abort('Client disconnected');

    await expect(
      appService.executeAndPersistUrlScan(
        'auth-uid-123',
        { url: 'https://example.com/' },
        controller.signal,
      ),
    ).rejects.toMatchObject({ name: 'AbortError' });

    expect(scanUrlSpy).not.toHaveBeenCalled();
    expect(persistUrlScan).not.toHaveBeenCalled();
  });

  it('prevents persistence when cancellation is observed after scan completion but before persistence begins', async () => {
    const controller = new AbortController();
    const realUrlScanService = makeRealUrlScanService('SAFE_CLEAN');
    const scanUrl = vi.fn<UrlScanService['scanUrl']>(async (req, signal) => {
      const output = await realUrlScanService.scanUrl(req, signal);
      controller.abort('Cancelled right after scan completed');
      return output;
    });
    const persistUrlScan = vi.fn<ScanRepository['persistUrlScan']>();
    const appService = new ScanApplicationService({
      urlScanService: { scanUrl },
      scanRepository: { persistUrlScan },
    });

    await expect(
      appService.executeAndPersistUrlScan(
        'auth-uid-123',
        { url: 'https://example.com/' },
        controller.signal,
      ),
    ).rejects.toMatchObject({ name: 'AbortError' });

    expect(persistUrlScan).not.toHaveBeenCalled();
  });

  it('never exposes raw URL, sensitive query tokens, or fragments in returned application result', async () => {
    const urlScanService = makeRealUrlScanService('SAFE_CLEAN');
    const persistUrlScan = vi.fn<ScanRepository['persistUrlScan']>(
      async (_uid, output) => makePersistResult(output),
    );
    const appService = new ScanApplicationService({
      urlScanService,
      scanRepository: {
        persistUrlScan,
        listUserScans: vi.fn(),
        findScanWithEvidence: vi.fn(),
        deleteUserScan: vi.fn(),
        deleteAllUserScans: vi.fn(),
      },
    });

    const result = await appService.executeAndPersistUrlScan('auth-uid-123', {
      url: 'https://Example.COM/oauth/cb?token=topsecret123&page=2#access_token=fragsecret',
    });
    const serialized = JSON.stringify(result);

    expect(result.target.sanitizedUrl).toBe(
      'https://example.com/oauth/cb?token=%5BREDACTED%5D&page=2',
    );
    expect(serialized).not.toContain('topsecret123');
    expect(serialized).not.toContain('fragsecret');
    expect(serialized).not.toContain('#');
  });

  it('lists scans and maps scan details with sanitized evidence explanation', async () => {
    const listUserScans = vi.fn<ScanRepository['listUserScans']>(async () => ({
      items: [],
      pagination: {
        page: 1,
        limit: 20,
        totalItems: 0,
        totalPages: 1,
        hasNextPage: false,
        hasPreviousPage: false,
      },
    }));
    const findScanWithEvidence = vi.fn<ScanRepository['findScanWithEvidence']>(
      async () => ({
        scan: makePersistResult({
          scanId: SCAN_ID,
          scanType: 'URL',
          verdict: 'MALICIOUS',
          assessmentLevel: 'HIGH_COVERAGE',
          target: {
            sanitizedUrl: 'https://evil.example/',
            hostname: 'evil.example',
            originalScheme: 'https',
            port: '',
            isIpLiteral: false,
            redactedQueryParams: [],
          },
          evidenceSummary: [],
          appliedRules: ['STRONG_MALICIOUS_EVIDENCE'],
          explanation: 'Malicious verdict.',
          providerStatus: [],
          createdAt: NOW.toISOString(),
        }).scan,
        evidence: [
          {
            source: 'mock-threat-intel',
            origin: 'PROVIDER',
            indicatorType: 'DOMAIN',
            indicatorValue: 'evil.example',
            severity: 'CRITICAL',
            confidence: 'HIGH',
            reliability: 'HIGH',
            timestamp: NOW.toISOString(),
            explanation: 'Confirmed phishing domain.',
            expiresAt: new Date(NOW.getTime() + 30 * 86_400_000).toISOString(),
          },
        ],
        evidenceAvailable: true,
        evidenceRetentionExpired: false,
      }),
    );

    const appService = new ScanApplicationService({
      urlScanService: makeRealUrlScanService('SAFE_CLEAN'),
      scanRepository: {
        persistUrlScan: vi.fn(),
        listUserScans,
        findScanWithEvidence,
        deleteUserScan: vi.fn(),
        deleteAllUserScans: vi.fn(),
      },
    });

    const listRes = await appService.listScans('  auth-uid-123  ', { page: 1 });
    expect(listUserScans).toHaveBeenCalledWith({
      page: 1,
      firebaseUid: 'auth-uid-123',
    });
    expect(listRes.pagination.page).toBe(1);

    const detail = await appService.getScanDetails('auth-uid-123', SCAN_ID);
    expect(detail?.evidenceSummary[0]?.explanation).toBe(
      'Confirmed phishing domain.',
    );
    expect(detail?.evidenceAvailable).toBe(true);
    expect(detail?.evidenceRetentionExpired).toBe(false);
  });

  it('delegates deleteScan and deleteAllScans with trimmed firebaseUid', async () => {
    const deleteUserScan = vi.fn<ScanRepository['deleteUserScan']>(
      async (_uid, scanId) => ({ scanId, deleted: true }),
    );
    const deleteAllUserScans = vi.fn<ScanRepository['deleteAllUserScans']>(
      async () => ({ deletedScansCount: 3, deletedEvidenceCount: 5 }),
    );

    const appService = new ScanApplicationService({
      urlScanService: makeRealUrlScanService('SAFE_CLEAN'),
      scanRepository: {
        persistUrlScan: vi.fn(),
        listUserScans: vi.fn(),
        findScanWithEvidence: vi.fn(),
        deleteUserScan,
        deleteAllUserScans,
      },
    });

    expect(await appService.deleteScan('  auth-uid-123  ', SCAN_ID)).toEqual({
      scanId: SCAN_ID,
      deleted: true,
    });
    expect(deleteUserScan).toHaveBeenCalledWith(
      'auth-uid-123',
      SCAN_ID,
      undefined,
    );

    expect(await appService.deleteAllScans('  auth-uid-123  ')).toEqual({
      deletedScansCount: 3,
      deletedEvidenceCount: 5,
    });
    expect(deleteAllUserScans).toHaveBeenCalledWith('auth-uid-123');
  });

  it('executes and persists MESSAGE scans, handles persistence failure cleanly, and aborts on cancellation', async () => {
    const scanMessage = vi.fn(async () => ({
      scanId: SCAN_ID,
      scanType: 'MESSAGE' as const,
      verdict: 'INCONCLUSIVE' as const,
      assessmentLevel: 'INSUFFICIENT_EVIDENCE' as const,
      messageSummary: {
        channel: 'sms' as const,
        characterLength: 25,
        extractedUrlCount: 0,
        scannedUrlCount: 0,
        malformedOrBlockedUrlCount: 0,
        detectedCategories: [],
      },
      evidenceSummary: [],
      appliedRules: ['MESSAGE_NO_URLS_OR_INDICATORS'],
      explanation: 'No URLs or phishing indicators were detected.',
      providerStatus: [],
      createdAt: NOW.toISOString(),
    }));

    const persistMessageScan = vi.fn<ScanRepository['persistMessageScan']>(
      async (_uid, output) => ({
        persisted: true as const,
        scan: {
          scanId: output.scanId,
          scanType: output.scanType,
          verdict: output.verdict,
          assessmentLevel: output.assessmentLevel,
          messageSummary: output.messageSummary,
          evidenceCount: 0,
          createdAt: output.createdAt,
          expiresAt: new Date(NOW.getTime() + 90 * 86_400_000).toISOString(),
          providerStatus: [],
          appliedRules: output.appliedRules,
          explanation: output.explanation,
        },
      }),
    );

    const appService = new ScanApplicationService({
      urlScanService: makeRealUrlScanService('SAFE_CLEAN'),
      messageScanService: { scanMessage },
      scanRepository: {
        persistUrlScan: vi.fn(),
        persistMessageScan,
        listUserScans: vi.fn(),
        findScanWithEvidence: vi.fn(),
        deleteUserScan: vi.fn(),
        deleteAllUserScans: vi.fn(),
      },
    });

    const ok = await appService.executeAndPersistMessageScan('auth-uid-123', {
      message: 'Hello, checking in today.',
      channel: 'sms',
    });
    expect(ok.persisted).toBe(true);
    expect(ok.verdict).toBe('INCONCLUSIVE');
    expect(persistMessageScan).toHaveBeenCalledTimes(1);

    // Persistence failure returns verdict with persistenceWarning
    persistMessageScan.mockRejectedValueOnce(
      new ScanPersistenceError('PERSISTENCE_FAILED', 'DB down'),
    );
    const unpersisted = await appService.executeAndPersistMessageScan(
      'auth-uid-123',
      { message: 'Hello, checking in today.' },
    );
    expect(unpersisted.persisted).toBe(false);
    expect(unpersisted.verdict).toBe('INCONCLUSIVE');

    // Cancellation prevents persistence
    const controller = new AbortController();
    controller.abort('Cancelled');
    await expect(
      appService.executeAndPersistMessageScan(
        'auth-uid-123',
        { message: 'Hello' },
        controller.signal,
      ),
    ).rejects.toMatchObject({ name: 'AbortError' });
    expect(persistMessageScan).toHaveBeenCalledTimes(2);
  });

  it('maps persisted aiExplanation on getScanDetails and validates saveAIExplanation', async () => {
    const urlScanService = makeRealUrlScanService('SAFE_CLEAN');
    const persistedAI = {
      riskLevel: 'HIGH' as const,
      generatedBy: 'ai' as const,
      providerName: 'gemini',
      generatedAt: '2026-12-01T10:00:00.000Z',
      explanation: {
        summary: 'Multiple high-severity phishing indicators were detected.',
        keyFindings: ['Engine detections exceeded malicious threshold.'],
        recommendedActions: ['Do not open this URL or enter credentials.'],
        limitations: 'Based on retained provider telemetry only.',
      },
    };

    const findScanWithEvidence = vi.fn<ScanRepository['findScanWithEvidence']>(
      async (_uid, scanId) => ({
        scan: {
          scanId,
          scanType: 'URL',
          verdict: 'MALICIOUS',
          assessmentLevel: 'HIGH_COVERAGE',
          evidenceCount: 0,
          providerStatus: [],
          appliedRules: ['STRONG_MALICIOUS_EVIDENCE'],
          explanation: 'Deterministic malicious explanation.',
          createdAt: '2026-11-30T10:00:00.000Z',
          expiresAt: '2027-02-28T10:00:00.000Z',
          aiExplanation: persistedAI,
        },
        evidence: [],
        evidenceAvailable: true,
        evidenceRetentionExpired: false,
      }),
    );

    const saveAIExplanationIfAbsent = vi.fn<
      ScanRepository['saveAIExplanationIfAbsent']
    >(async (_uid, _scanId, aiExplanation) => aiExplanation);

    const appService = new ScanApplicationService({
      urlScanService,
      scanRepository: {
        persistUrlScan: vi.fn(),
        listUserScans: vi.fn(),
        findScanWithEvidence,
        saveAIExplanationIfAbsent,
        deleteUserScan: vi.fn(),
        deleteAllUserScans: vi.fn(),
      },
    });

    const detail = await appService.getScanDetails(
      'uid-1',
      '11111111-2222-4333-8444-555555555555',
    );
    expect(detail?.aiExplanation).toEqual({
      scanId: '11111111-2222-4333-8444-555555555555',
      verdict: 'MALICIOUS',
      ...persistedAI,
    });

    await expect(
      appService.saveAIExplanation('', '11111111-2222-4333-8444-555555555555', {
        scanId: '11111111-2222-4333-8444-555555555555',
        verdict: 'MALICIOUS',
        ...persistedAI,
      }),
    ).rejects.toMatchObject({ code: 'INVALID_INPUT' });

    await expect(
      appService.saveAIExplanation(
        'uid-1',
        '11111111-2222-4333-8444-555555555555',
        {
          scanId: '11111111-2222-4333-8444-555555555555',
          verdict: 'MALICIOUS',
          ...persistedAI,
          generatedBy: 'fallback',
        },
      ),
    ).rejects.toMatchObject({ code: 'INVALID_INPUT' });

    const saved = await appService.saveAIExplanation(
      'uid-1',
      '11111111-2222-4333-8444-555555555555',
      {
        scanId: '11111111-2222-4333-8444-555555555555',
        verdict: 'MALICIOUS',
        ...persistedAI,
      },
    );
    expect(saveAIExplanationIfAbsent).toHaveBeenCalledTimes(1);
    expect(saved?.providerName).toBe('gemini');
  });
});
