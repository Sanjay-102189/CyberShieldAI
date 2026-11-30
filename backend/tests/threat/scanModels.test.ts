import { describe, expect, it } from 'vitest';
import { DetailedEvidenceModel } from '../../src/models/detailedEvidence.model.js';
import { ScanModel } from '../../src/models/scan.model.js';

const VALID_SCAN_ID = 'c7a6e1e0-8b2f-4b7b-9d91-3e5f8f94d1a2';
const NOW = new Date('2026-11-30T12:00:00.000Z');
const SCAN_EXPIRES = new Date(NOW.getTime() + 90 * 86_400_000);
const EVIDENCE_EXPIRES = new Date(NOW.getTime() + 30 * 86_400_000);

function makeValidScanPayload() {
  return {
    scanId: VALID_SCAN_ID,
    firebaseUid: 'user-uid-123',
    scanType: 'URL' as const,
    verdict: 'SAFE' as const,
    assessmentLevel: 'HIGH_COVERAGE' as const,
    target: {
      sanitizedUrl: 'https://example.com/login?token=%5BREDACTED%5D',
      hostname: 'example.com',
      originalScheme: 'https' as const,
      port: '',
      isIpLiteral: false,
      redactedQueryParams: ['token'],
    },
    evidenceCount: 1,
    providerStatus: [
      {
        providerName: 'mock-threat-intel',
        available: true,
        queryStatus: 'COMPLETED' as const,
        errorCategory: 'NONE' as const,
      },
    ],
    appliedRules: ['SAFE_MINIMUM_EVIDENCE_MET'],
    explanation: 'All queried providers completed cleanly.',
    createdAt: NOW,
    expiresAt: SCAN_EXPIRES,
  };
}

function makeValidEvidencePayload() {
  return {
    scanId: VALID_SCAN_ID,
    firebaseUid: 'user-uid-123',
    source: 'mock-threat-intel',
    origin: 'PROVIDER' as const,
    indicatorType: 'DOMAIN',
    severity: 'MEDIUM' as const,
    confidence: 'MEDIUM' as const,
    reliability: 'MEDIUM' as const,
    sanitizedIndicatorValue: 'example.com',
    sanitizedExplanation: 'Low-volume indicator observed.',
    observedAt: NOW,
    expiresAt: EVIDENCE_EXPIRES,
  };
}

describe('ScanModel & DetailedEvidenceModel schema validation', () => {
  it('validates compliant scan and detailed evidence documents', () => {
    const scanDoc = new ScanModel(makeValidScanPayload());
    const evidenceDoc = new DetailedEvidenceModel(makeValidEvidencePayload());

    expect(scanDoc.validateSync()).toBeUndefined();
    expect(evidenceDoc.validateSync()).toBeUndefined();
  });

  it('rejects missing required fields on ScanModel and DetailedEvidenceModel', () => {
    const missingScan = new ScanModel({});
    const scanErr = missingScan.validateSync();
    expect(scanErr).toBeDefined();
    expect(scanErr?.errors.scanId).toBeDefined();
    expect(scanErr?.errors.firebaseUid).toBeDefined();
    expect(scanErr?.errors.verdict).toBeDefined();
    expect(scanErr?.errors.target).toBeDefined();
    expect(scanErr?.errors.expiresAt).toBeDefined();

    const missingEvidence = new DetailedEvidenceModel({});
    const evErr = missingEvidence.validateSync();
    expect(evErr).toBeDefined();
    expect(evErr?.errors.scanId).toBeDefined();
    expect(evErr?.errors.firebaseUid).toBeDefined();
    expect(evErr?.errors.severity).toBeDefined();
    expect(evErr?.errors.expiresAt).toBeDefined();
  });

  it('rejects invalid enum values and non-UUID scanId', () => {
    const badScan = new ScanModel({
      ...makeValidScanPayload(),
      scanId: 'not-a-uuid',
      verdict: 'DANGEROUS',
      scanType: 'DNS',
    });
    const scanErr = badScan.validateSync();
    expect(scanErr?.errors.scanId).toBeDefined();
    expect(scanErr?.errors.verdict).toBeDefined();
    expect(scanErr?.errors.scanType).toBeDefined();

    const badEvidence = new DetailedEvidenceModel({
      ...makeValidEvidencePayload(),
      severity: 'EXTREME',
      origin: 'EXTERNAL',
    });
    const evErr = badEvidence.validateSync();
    expect(evErr?.errors.severity).toBeDefined();
    expect(evErr?.errors.origin).toBeDefined();
  });

  it('rejects invalid timestamps and retention values where expiresAt <= createdAt / observedAt', () => {
    const badRetentionScan = new ScanModel({
      ...makeValidScanPayload(),
      expiresAt: NOW,
    });
    expect(badRetentionScan.validateSync()?.errors.expiresAt).toBeDefined();

    const badDateScan = new ScanModel({
      ...makeValidScanPayload(),
      expiresAt: new Date('invalid'),
    });
    expect(badDateScan.validateSync()?.errors.expiresAt).toBeDefined();

    const badRetentionEvidence = new DetailedEvidenceModel({
      ...makeValidEvidencePayload(),
      expiresAt: new Date(NOW.getTime() - 1000),
    });
    expect(
      badRetentionEvidence.validateSync()?.errors.expiresAt,
    ).toBeDefined();
  });

  it('enforces exact 90-day scan retention and 30-day evidence retention (rejecting shorter, longer, or missing/invalid anchors)', () => {
    // Shorter / longer scan expiry fail
    expect(
      new ScanModel({
        ...makeValidScanPayload(),
        expiresAt: new Date(NOW.getTime() + 89 * 86_400_000),
      }).validateSync()?.errors.expiresAt,
    ).toBeDefined();
    expect(
      new ScanModel({
        ...makeValidScanPayload(),
        expiresAt: new Date(NOW.getTime() + 91 * 86_400_000),
      }).validateSync()?.errors.expiresAt,
    ).toBeDefined();

    // Missing / invalid createdAt anchor on scan fails
    expect(
      new ScanModel({
        ...makeValidScanPayload(),
        createdAt: new Date('invalid'),
      }).validateSync()?.errors.expiresAt,
    ).toBeDefined();

    // Shorter / longer evidence expiry fail
    expect(
      new DetailedEvidenceModel({
        ...makeValidEvidencePayload(),
        expiresAt: new Date(NOW.getTime() + 29 * 86_400_000),
      }).validateSync()?.errors.expiresAt,
    ).toBeDefined();
    expect(
      new DetailedEvidenceModel({
        ...makeValidEvidencePayload(),
        expiresAt: new Date(NOW.getTime() + 31 * 86_400_000),
      }).validateSync()?.errors.expiresAt,
    ).toBeDefined();

    // Missing / invalid observedAt anchor on evidence fails
    expect(
      new DetailedEvidenceModel({
        ...makeValidEvidencePayload(),
        observedAt: undefined,
      }).validateSync()?.errors.expiresAt,
    ).toBeDefined();
  });

  it('rejects unexpected sensitive fields via strict schema enforcement', () => {
    expect(
      () =>
        new ScanModel({
          ...makeValidScanPayload(),
          rawUrl: 'https://example.com/?token=secret',
        }),
    ).toThrow();

    expect(() => {
      const doc = new ScanModel({
        ...makeValidScanPayload(),
        target: {
          ...makeValidScanPayload().target,
          normalizedUrl: 'https://example.com/?token=secret',
        },
      });
      const err = doc.validateSync();
      if (err) throw err;
    }).toThrow();

    expect(
      () =>
        new DetailedEvidenceModel({
          ...makeValidEvidencePayload(),
          token: 'raw-oauth-token',
        }),
    ).toThrow();
  });

  it('declares required unique, pagination, ownership, and TTL indexes on both schemas', () => {
    const scanIndexes = ScanModel.schema.indexes();
    expect(
      scanIndexes.some(
        ([fields, opts]) => fields.scanId === 1 && opts.unique === true,
      ),
    ).toBe(true);
    expect(
      scanIndexes.some(
        ([fields]) =>
          fields.firebaseUid === 1 &&
          fields.createdAt === -1 &&
          fields._id === -1,
      ),
    ).toBe(true);
    expect(
      scanIndexes.some(
        ([fields, opts]) =>
          fields.expiresAt === 1 && opts.expireAfterSeconds === 0,
      ),
    ).toBe(true);

    const evidenceIndexes = DetailedEvidenceModel.schema.indexes();
    expect(
      evidenceIndexes.some(
        ([fields]) => fields.scanId === 1 && fields.firebaseUid === 1,
      ),
    ).toBe(true);
    expect(
      evidenceIndexes.some(
        ([fields, opts]) =>
          fields.expiresAt === 1 && opts.expireAfterSeconds === 0,
      ),
    ).toBe(true);
  });

  it('enforces conditional target vs messageSummary validation and strict unknown-field rejection', () => {
    const messageScan = new ScanModel({
      scanId: '22222222-2222-4333-8444-555555555555',
      firebaseUid: 'user-123',
      scanType: 'MESSAGE',
      verdict: 'INCONCLUSIVE',
      assessmentLevel: 'INSUFFICIENT_EVIDENCE',
      messageSummary: {
        channel: 'sms',
        characterLength: 42,
        extractedUrlCount: 0,
        scannedUrlCount: 0,
        malformedOrBlockedUrlCount: 0,
        detectedCategories: [],
      },
      evidenceCount: 0,
      providerStatus: [],
      appliedRules: ['MESSAGE_NO_URLS_OR_INDICATORS'],
      explanation: 'No URLs or phishing indicators were detected.',
      createdAt: NOW,
      expiresAt: new Date(NOW.getTime() + 90 * 86_400_000),
    });
    expect(messageScan.validateSync()).toBeUndefined();

    // MESSAGE scan without messageSummary fails
    expect(
      new ScanModel({
        scanId: '33333333-2222-4333-8444-555555555555',
        firebaseUid: 'user-123',
        scanType: 'MESSAGE',
        verdict: 'INCONCLUSIVE',
        assessmentLevel: 'INSUFFICIENT_EVIDENCE',
        explanation: 'Missing messageSummary.',
        createdAt: NOW,
        expiresAt: new Date(NOW.getTime() + 90 * 86_400_000),
      }).validateSync()?.errors.messageSummary,
    ).toBeDefined();

    // MESSAGE scan with target fails
    expect(
      new ScanModel({
        ...makeValidScanPayload(),
        scanId: '44444444-2222-4333-8444-555555555555',
        scanType: 'MESSAGE',
        messageSummary: {
          channel: 'sms',
          characterLength: 20,
          extractedUrlCount: 0,
          scannedUrlCount: 0,
          malformedOrBlockedUrlCount: 0,
          detectedCategories: [],
        },
      }).validateSync()?.errors.target,
    ).toBeDefined();

    // Unknown field inside messageSummary is rejected by strict: 'throw'
    expect(() => {
      const doc = new ScanModel({
        scanId: '55555555-2222-4333-8444-555555555555',
        firebaseUid: 'user-123',
        scanType: 'MESSAGE',
        verdict: 'INCONCLUSIVE',
        assessmentLevel: 'INSUFFICIENT_EVIDENCE',
        messageSummary: {
          channel: 'sms',
          characterLength: 20,
          extractedUrlCount: 0,
          scannedUrlCount: 0,
          malformedOrBlockedUrlCount: 0,
          detectedCategories: [],
          rawMessage: 'leaked text',
        },
        explanation: 'Test.',
        createdAt: NOW,
        expiresAt: new Date(NOW.getTime() + 90 * 86_400_000),
      });
      const err = doc.validateSync();
      if (err) throw err;
    }).toThrow();
  });
});
