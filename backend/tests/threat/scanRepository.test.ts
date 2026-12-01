import type { Model } from 'mongoose';
import { beforeEach, describe, expect, it } from 'vitest';
import {
  DetailedEvidenceModel,
  type DetailedEvidenceDocument,
} from '../../src/models/detailedEvidence.model.js';
import { ScanModel, type ScanDocument } from '../../src/models/scan.model.js';
import {
  MAX_SCAN_PAGE_SIZE,
  MongooseScanRepository,
  ScanPersistenceError,
} from '../../src/repositories/scan.repository.js';
import type { UrlScanOutput } from '../../src/services/threat/urlScan.service.js';

type StoredScan = ScanDocument & { _id: number };
type StoredEvidence = DetailedEvidenceDocument & { _id: number };

type SessionMode =
  | 'transaction'
  | 'unsupported'
  | 'unsupported_exact'
  | 'code20_unrelated'
  | 'illegal_op_unrelated'
  | 'transient_replica_error'
  | 'unknown_commit'
  | 'start_session_error'
  | 'no_session_api';

function createInMemoryScanHarness() {
  const scans: StoredScan[] = [];
  const evidences: StoredEvidence[] = [];
  let nextId = 1;
  let sessionMode: SessionMode = 'transaction';
  let failEvidenceInsertOnce = false;
  let failCleanupOnce = false;
  let fallbackCreateCalls = 0;
  let cleanupDeleteCalls = 0;
  let sessionEndCalls = 0;

  const matchesFilter = (
    doc: Record<string, unknown>,
    filter: Record<string, unknown>,
  ): boolean => {
    for (const [key, expected] of Object.entries(filter)) {
      const actual = doc[key];
      if (
        expected !== null &&
        typeof expected === 'object' &&
        '$exists' in expected
      ) {
        const shouldExist = (expected as { $exists: boolean }).$exists;
        const exists = actual !== undefined;
        if (exists !== shouldExist) {
          return false;
        }
      } else if (
        expected !== null &&
        typeof expected === 'object' &&
        '$gt' in expected
      ) {
        const gt = (expected as { $gt: Date }).$gt;
        if (!(actual instanceof Date) || actual.getTime() <= gt.getTime()) {
          return false;
        }
      } else if (actual !== expected) {
        return false;
      }
    }
    return true;
  };

  let txSnapshot: {
    scans: StoredScan[];
    evidences: StoredEvidence[];
  } | null = null;

  const scanModel = {
    db: {
      async startSession() {
        if (sessionMode === 'start_session_error') {
          throw new Error('MongoNetworkError: failed to connect to server');
        }
        return {
          async withTransaction(fn: () => Promise<void>) {
            if (sessionMode === 'unsupported') {
              const err = new Error(
                'Transaction numbers are only allowed on a replica set member or mongos',
              ) as Error & { code?: number; codeName?: string };
              err.code = 20;
              err.codeName = 'IllegalOperation';
              throw err;
            }
            if (sessionMode === 'unsupported_exact') {
              throw new Error('Transactions are not supported');
            }
            if (sessionMode === 'code20_unrelated') {
              const err = new Error(
                'Cannot create namespace in multi-document transaction',
              ) as Error & { code?: number };
              err.code = 20;
              throw err;
            }
            if (sessionMode === 'illegal_op_unrelated') {
              const err = new Error(
                'Operation not permitted on capped collection',
              ) as Error & { codeName?: string };
              err.codeName = 'IllegalOperation';
              throw err;
            }
            if (sessionMode === 'transient_replica_error') {
              const err = new Error(
                'ReplicaSetNoPrimary: connection to replica set primary lost',
              ) as Error & { code?: number; codeName?: string; errorLabels?: string[] };
              err.code = 10107;
              err.codeName = 'NotWritablePrimary';
              err.errorLabels = ['TransientTransactionError'];
              throw err;
            }
            if (sessionMode === 'unknown_commit') {
              const err = new Error(
                'Write concern error during commit on replica set',
              ) as Error & { errorLabels?: string[] };
              err.errorLabels = ['UnknownTransactionCommitResult'];
              throw err;
            }
            txSnapshot = {
              scans: structuredClone(scans),
              evidences: structuredClone(evidences),
            };
            try {
              await fn();
              txSnapshot = null;
            } catch (err) {
              if (txSnapshot) {
                scans.splice(0, scans.length, ...txSnapshot.scans);
                evidences.splice(0, evidences.length, ...txSnapshot.evidences);
                txSnapshot = null;
              }
              throw err;
            }
          },
          async endSession() {
            sessionEndCalls += 1;
          },
        };
      },
    },
    async create(docsOrDoc: ScanDocument | ScanDocument[], opts?: { session?: unknown }) {
      if (!opts?.session) {
        fallbackCreateCalls += 1;
      }
      const items = Array.isArray(docsOrDoc) ? docsOrDoc : [docsOrDoc];
      for (const item of items) {
        const validationErr = new ScanModel(item).validateSync();
        if (validationErr) throw validationErr;
        if (scans.some((s) => s.scanId === item.scanId)) {
          const dupErr = new Error(
            `E11000 duplicate key error collection: scans index: scanId_1 dup key: { scanId: "${item.scanId}" }`,
          ) as Error & { code?: number };
          dupErr.code = 11000;
          throw dupErr;
        }
        scans.push({ ...structuredClone(item), _id: nextId++ });
      }
      return items;
    },
    find(filter: Record<string, unknown>) {
      let result = scans.filter((s) =>
        matchesFilter(s as unknown as Record<string, unknown>, filter),
      );
      return {
        sort(sortSpec: { createdAt: 1 | -1; _id: 1 | -1 }) {
          const dir = sortSpec.createdAt;
          result = [...result].sort((a, b) => {
            const diff = a.createdAt.getTime() - b.createdAt.getTime();
            if (diff !== 0) return diff * dir;
            return (a._id - b._id) * dir;
          });
          return this;
        },
        skip(n: number) {
          result = result.slice(n);
          return this;
        },
        limit(n: number) {
          result = result.slice(0, n);
          return this;
        },
        async lean() {
          return structuredClone(result);
        },
      };
    },
    async countDocuments(filter: Record<string, unknown>) {
      return scans.filter((s) =>
        matchesFilter(s as unknown as Record<string, unknown>, filter),
      ).length;
    },
    findOne(filter: Record<string, unknown>) {
      const found = scans.find((s) =>
        matchesFilter(s as unknown as Record<string, unknown>, filter),
      );
      return {
        async lean() {
          return found ? structuredClone(found) : null;
        },
      };
    },
    findOneAndUpdate(
      filter: Record<string, unknown>,
      update: { $set?: Record<string, unknown> },
      options?: { new?: boolean; runValidators?: boolean },
    ) {
      return {
        async lean() {
          const found = scans.find((s) =>
            matchesFilter(s as unknown as Record<string, unknown>, filter),
          );
          if (!found) {
            return null;
          }
          const { _id: _ignoredId, ...docWithoutId } = structuredClone(found);
          const candidate = {
            ...docWithoutId,
            ...(update.$set ? structuredClone(update.$set) : {}),
          };
          if (options?.runValidators) {
            const validationErr = new ScanModel(candidate).validateSync();
            if (validationErr) {
              throw validationErr;
            }
          }
          Object.assign(found, update.$set ? structuredClone(update.$set) : {});
          return structuredClone(found);
        },
      };
    },
    async deleteOne(filter: Record<string, unknown>) {
      const idx = scans.findIndex((s) =>
        matchesFilter(s as unknown as Record<string, unknown>, filter),
      );
      if (idx === -1) return { deletedCount: 0 };
      scans.splice(idx, 1);
      return { deletedCount: 1 };
    },
    async deleteMany(filter: Record<string, unknown>) {
      cleanupDeleteCalls += 1;
      if (failCleanupOnce) {
        failCleanupOnce = false;
        throw new Error('Simulated cleanup failure');
      }
      const before = scans.length;
      for (let i = scans.length - 1; i >= 0; i--) {
        if (
          matchesFilter(scans[i] as unknown as Record<string, unknown>, filter)
        ) {
          scans.splice(i, 1);
        }
      }
      return { deletedCount: before - scans.length };
    },
  };

  const evidenceModel = {
    async insertMany(docs: DetailedEvidenceDocument[]) {
      if (failEvidenceInsertOnce) {
        failEvidenceInsertOnce = false;
        throw new Error('Simulated evidence write failure');
      }
      for (const item of docs) {
        const validationErr = new DetailedEvidenceModel(item).validateSync();
        if (validationErr) throw validationErr;
        evidences.push({ ...structuredClone(item), _id: nextId++ });
      }
      return docs;
    },
    find(filter: Record<string, unknown>) {
      let result = evidences.filter((e) =>
        matchesFilter(e as unknown as Record<string, unknown>, filter),
      );
      return {
        sort(sortSpec: { observedAt: 1 | -1; _id: 1 | -1 }) {
          const dir = sortSpec.observedAt;
          result = [...result].sort((a, b) => {
            const diff = a.observedAt.getTime() - b.observedAt.getTime();
            if (diff !== 0) return diff * dir;
            return (a._id - b._id) * dir;
          });
          return this;
        },
        async lean() {
          return structuredClone(result);
        },
      };
    },
    async deleteMany(filter: Record<string, unknown>) {
      cleanupDeleteCalls += 1;
      const before = evidences.length;
      for (let i = evidences.length - 1; i >= 0; i--) {
        if (
          matchesFilter(
            evidences[i] as unknown as Record<string, unknown>,
            filter,
          )
        ) {
          evidences.splice(i, 1);
        }
      }
      return { deletedCount: before - evidences.length };
    },
  };

  return {
    scans,
    evidences,
    getFallbackCreateCalls: () => fallbackCreateCalls,
    getCleanupDeleteCalls: () => cleanupDeleteCalls,
    getSessionEndCalls: () => sessionEndCalls,
    setSessionMode(mode: SessionMode) {
      sessionMode = mode;
    },
    setFailEvidenceInsertOnce(value: boolean) {
      failEvidenceInsertOnce = value;
    },
    setFailCleanupOnce(value: boolean) {
      failCleanupOnce = value;
    },
    clear() {
      scans.length = 0;
      evidences.length = 0;
      nextId = 1;
      sessionMode = 'transaction';
      failEvidenceInsertOnce = false;
      failCleanupOnce = false;
      fallbackCreateCalls = 0;
      cleanupDeleteCalls = 0;
      sessionEndCalls = 0;
    },
    scanModel: scanModel as unknown as Model<ScanDocument>,
    evidenceModel: evidenceModel as unknown as Model<DetailedEvidenceDocument>,
  };
}

function makeScanOutput(overrides?: Partial<UrlScanOutput>): UrlScanOutput {
  const createdAt = overrides?.createdAt ?? '2026-11-30T12:00:00.000Z';
  return {
    scanId: 'c7a6e1e0-8b2f-4b7b-9d91-3e5f8f94d1a2',
    scanType: 'URL',
    verdict: 'MALICIOUS',
    assessmentLevel: 'HIGH_COVERAGE',
    target: {
      sanitizedUrl: 'https://evil.example/cb?token=%5BREDACTED%5D',
      hostname: 'evil.example',
      originalScheme: 'https',
      port: '',
      isIpLiteral: false,
      redactedQueryParams: ['token'],
    },
    evidenceSummary: [
      {
        source: 'mock-threat-intel',
        origin: 'PROVIDER',
        indicatorType: 'DOMAIN',
        indicatorValue: 'evil.example',
        severity: 'CRITICAL',
        confidence: 'HIGH',
        reliability: 'HIGH',
        timestamp: createdAt,
        explanation: 'Mock provider flagged domain.',
      },
    ],
    appliedRules: ['STRONG_MALICIOUS_EVIDENCE'],
    explanation: 'Credible high-severity threat detections met MALICIOUS.',
    providerStatus: [
      {
        providerName: 'mock-threat-intel',
        available: true,
        queryStatus: 'COMPLETED',
        errorCategory: 'NONE',
      },
    ],
    createdAt,
    ...overrides,
  };
}

describe('MongooseScanRepository & Atomic Persistence', () => {
  const harness = createInMemoryScanHarness();
  const repo = new MongooseScanRepository({
    scanModel: harness.scanModel,
    evidenceModel: harness.evidenceModel,
  });

  beforeEach(() => {
    harness.clear();
  });

  it('persists scan (90d TTL) and evidence (30d TTL) atomically via transaction and hides internal _id', async () => {
    const output = makeScanOutput();
    const res = await repo.persistUrlScan('user-1', output);

    expect(res.persisted).toBe(true);
    expect(res.scan.scanId).toBe(output.scanId);
    expect(res.scan.evidenceCount).toBe(1);
    expect('_id' in res.scan).toBe(false);
    expect(harness.scans).toHaveLength(1);
    expect(harness.evidences).toHaveLength(1);

    const scanDiffDays =
      (harness.scans[0]!.expiresAt.getTime() -
        harness.scans[0]!.createdAt.getTime()) /
      86_400_000;
    const evDiffDays =
      (harness.evidences[0]!.expiresAt.getTime() -
        harness.evidences[0]!.observedAt.getTime()) /
      86_400_000;
    expect(scanDiffDays).toBe(90);
    expect(evDiffDays).toBe(30);
  });

  it('falls back cleanly when transactions are unsupported (standalone MongoDB)', async () => {
    harness.setSessionMode('unsupported');
    const res = await repo.persistUrlScan('user-1', makeScanOutput());

    expect(res.persisted).toBe(true);
    expect(harness.scans).toHaveLength(1);
    expect(harness.evidences).toHaveLength(1);
  });

  it('rolls back partial writes with compensating cleanup when evidence insert fails in fallback mode', async () => {
    harness.setSessionMode('unsupported');
    harness.setFailEvidenceInsertOnce(true);

    await expect(
      repo.persistUrlScan('user-1', makeScanOutput()),
    ).rejects.toMatchObject({
      name: 'ScanPersistenceError',
      code: 'PERSISTENCE_FAILED',
    });

    expect(harness.scans).toHaveLength(0);
    expect(harness.evidences).toHaveLength(0);
  });

  it('rolls back scan in transaction mode when evidence insert fails (no orphaned records)', async () => {
    harness.setSessionMode('transaction');
    harness.setFailEvidenceInsertOnce(true);

    await expect(
      repo.persistUrlScan('user-1', makeScanOutput()),
    ).rejects.toBeInstanceOf(ScanPersistenceError);

    expect(harness.scans).toHaveLength(0);
    expect(harness.evidences).toHaveLength(0);
  });

  it('surfaces CLEANUP_FAILED when both fallback write and compensating cleanup fail', async () => {
    harness.setSessionMode('unsupported');
    harness.setFailEvidenceInsertOnce(true);
    harness.setFailCleanupOnce(true);

    await expect(
      repo.persistUrlScan('user-1', makeScanOutput()),
    ).rejects.toMatchObject({
      name: 'ScanPersistenceError',
      code: 'CLEANUP_FAILED',
    });
  });

  it('does not trigger fallback on generic startSession() failure, transient replica-set error, or unknown commit outcome, and always closes session', async () => {
    harness.setSessionMode('start_session_error');
    await expect(
      repo.persistUrlScan('user-1', makeScanOutput()),
    ).rejects.toMatchObject({
      name: 'ScanPersistenceError',
      code: 'PERSISTENCE_FAILED',
    });
    expect(harness.getFallbackCreateCalls()).toBe(0);

    harness.setSessionMode('transient_replica_error');
    await expect(
      repo.persistUrlScan('user-1', makeScanOutput()),
    ).rejects.toMatchObject({
      name: 'ScanPersistenceError',
      code: 'PERSISTENCE_FAILED',
    });
    expect(harness.getFallbackCreateCalls()).toBe(0);
    expect(harness.getSessionEndCalls()).toBe(1);

    harness.setSessionMode('unknown_commit');
    await expect(
      repo.persistUrlScan('user-1', makeScanOutput()),
    ).rejects.toMatchObject({
      name: 'ScanPersistenceError',
      code: 'PERSISTENCE_FAILED',
    });
    expect(harness.getFallbackCreateCalls()).toBe(0);
    expect(harness.getSessionEndCalls()).toBe(2);

    // Successful transaction never invokes fallback and closes session
    harness.setSessionMode('transaction');
    const ok = await repo.persistUrlScan('user-1', makeScanOutput());
    expect(ok.persisted).toBe(true);
    expect(harness.getFallbackCreateCalls()).toBe(0);
    expect(harness.getSessionEndCalls()).toBe(3);
  });

  it('does not trigger fallback on bare code=20 or codeName=IllegalOperation without an unsupported-transaction message, and still closes session', async () => {
    harness.setSessionMode('code20_unrelated');
    await expect(
      repo.persistUrlScan('user-1', makeScanOutput()),
    ).rejects.toMatchObject({
      name: 'ScanPersistenceError',
      code: 'PERSISTENCE_FAILED',
    });
    expect(harness.getFallbackCreateCalls()).toBe(0);
    expect(harness.getSessionEndCalls()).toBe(1);

    harness.setSessionMode('illegal_op_unrelated');
    await expect(
      repo.persistUrlScan('user-1', makeScanOutput()),
    ).rejects.toMatchObject({
      name: 'ScanPersistenceError',
      code: 'PERSISTENCE_FAILED',
    });
    expect(harness.getFallbackCreateCalls()).toBe(0);
    expect(harness.getSessionEndCalls()).toBe(2);

    // Exact unsupported-transaction message before first write DOES trigger fallback
    harness.setSessionMode('unsupported_exact');
    const res = await repo.persistUrlScan('user-1', makeScanOutput());
    expect(res.persisted).toBe(true);
    expect(harness.getFallbackCreateCalls()).toBe(1);
    expect(harness.getSessionEndCalls()).toBe(3);
  });

  it('does not trigger fallback when an unsupported-transaction or IllegalOperation error occurs after the first scan write succeeds inside withTransaction', async () => {
    const baseScanModel = harness.scanModel;
    const baseEvidenceModel = harness.evidenceModel;

    for (const postWriteErr of [
      Object.assign(
        new Error(
          'Transaction numbers are only allowed on a replica set member or mongos',
        ),
        { code: 20, codeName: 'IllegalOperation' },
      ),
      Object.assign(
        new Error('Operation not permitted on capped collection'),
        { code: 20, codeName: 'IllegalOperation' },
      ),
    ]) {
      harness.clear();
      const postWriteFailEvidenceModel = {
        ...baseEvidenceModel,
        async insertMany() {
          throw postWriteErr;
        },
      } as unknown as typeof baseEvidenceModel;

      const scopedRepo = new MongooseScanRepository({
        scanModel: baseScanModel,
        evidenceModel: postWriteFailEvidenceModel,
      });

      await expect(
        scopedRepo.persistUrlScan('user-1', makeScanOutput()),
      ).rejects.toMatchObject({
        name: 'ScanPersistenceError',
        code: 'PERSISTENCE_FAILED',
      });

      expect(harness.getFallbackCreateCalls()).toBe(0);
      expect(harness.getSessionEndCalls()).toBe(1);
      expect(harness.scans).toHaveLength(0);
      expect(harness.evidences).toHaveLength(0);
    }
  });

  it('never deletes pre-existing scan or evidence when duplicate scanId occurs in standalone fallback mode', async () => {
    harness.setSessionMode('unsupported');
    const existing = makeScanOutput({ verdict: 'MALICIOUS' });
    await repo.persistUrlScan('user-1', existing);

    const deleteCallsBefore = harness.getCleanupDeleteCalls();
    const duplicateAttempt = makeScanOutput({
      verdict: 'SAFE',
      evidenceSummary: [],
    });

    await expect(
      repo.persistUrlScan('user-1', duplicateAttempt),
    ).rejects.toMatchObject({
      name: 'ScanPersistenceError',
      code: 'DUPLICATE_SCAN_ID',
    });

    expect(harness.getCleanupDeleteCalls()).toBe(deleteCallsBefore);
    expect(harness.scans).toHaveLength(1);
    expect(harness.scans[0]?.verdict).toBe('MALICIOUS');
    expect(harness.evidences).toHaveLength(1);
  });

  it('anchors each evidence expiresAt to its own observedAt + 30 days while keeping scan expiresAt at createdAt + 90 days', async () => {
    const scanCreatedAt = '2026-11-30T12:00:00.000Z';
    const earlierTs = '2026-11-30T10:00:00.000Z';
    const laterTs = '2026-11-30T12:05:00.000Z';

    const output = makeScanOutput({
      createdAt: scanCreatedAt,
      evidenceSummary: [
        {
          source: 'provider-a',
          origin: 'PROVIDER',
          indicatorType: 'DOMAIN',
          severity: 'HIGH',
          confidence: 'HIGH',
          reliability: 'MEDIUM',
          timestamp: earlierTs,
          explanation: 'Earlier observation.',
        },
        {
          source: 'provider-b',
          origin: 'PROVIDER',
          indicatorType: 'URL',
          severity: 'MEDIUM',
          confidence: 'MEDIUM',
          reliability: 'MEDIUM',
          timestamp: laterTs,
          explanation: 'Later observation.',
        },
      ],
    });

    await repo.persistUrlScan('user-1', output);

    expect(harness.scans[0]?.expiresAt.getTime()).toBe(
      Date.parse(scanCreatedAt) + 90 * 86_400_000,
    );
    expect(harness.evidences[0]?.observedAt.getTime()).toBe(
      Date.parse(earlierTs),
    );
    expect(harness.evidences[0]?.expiresAt.getTime()).toBe(
      Date.parse(earlierTs) + 30 * 86_400_000,
    );
    expect(harness.evidences[1]?.observedAt.getTime()).toBe(
      Date.parse(laterTs),
    );
    expect(harness.evidences[1]?.expiresAt.getTime()).toBe(
      Date.parse(laterTs) + 30 * 86_400_000,
    );
  });

  it('rejects duplicate scanId safely with DUPLICATE_SCAN_ID', async () => {
    const output = makeScanOutput();
    await repo.persistUrlScan('user-1', output);

    await expect(repo.persistUrlScan('user-1', output)).rejects.toMatchObject({
      name: 'ScanPersistenceError',
      code: 'DUPLICATE_SCAN_ID',
    });
    expect(harness.scans).toHaveLength(1);
  });

  it('enforces user ownership and excludes cross-user scans', async () => {
    const output = makeScanOutput();
    await repo.persistUrlScan('owner-uid', output);

    const ownerView = await repo.findScanWithEvidence(
      'owner-uid',
      output.scanId,
      new Date('2026-12-01T00:00:00.000Z'),
    );
    expect(ownerView).not.toBeNull();
    expect(ownerView?.evidence).toHaveLength(1);
    expect(ownerView?.evidenceAvailable).toBe(true);
    expect(ownerView?.evidenceRetentionExpired).toBe(false);

    const otherUserView = await repo.findScanWithEvidence(
      'attacker-uid',
      output.scanId,
      new Date('2026-12-01T00:00:00.000Z'),
    );
    expect(otherUserView).toBeNull();
  });

  it('excludes expired scans and distinguishes expired 30d evidence from zero-evidence scans before TTL runs', async () => {
    const output = makeScanOutput({
      createdAt: '2026-11-01T00:00:00.000Z',
    });
    await repo.persistUrlScan('user-1', output);

    // At day 45: scan is still within 90d, detailed evidence past 30d
    const day45 = new Date('2026-12-16T00:00:00.000Z');
    const detailDay45 = await repo.findScanWithEvidence(
      'user-1',
      output.scanId,
      day45,
    );
    expect(detailDay45).not.toBeNull();
    expect(detailDay45?.evidence).toEqual([]);
    expect(detailDay45?.evidenceAvailable).toBe(false);
    expect(detailDay45?.evidenceRetentionExpired).toBe(true);

    // At day 95: scan itself is expired even though TTL thread hasn't deleted it from harness
    const day95 = new Date('2027-02-04T00:00:00.000Z');
    expect(
      await repo.findScanWithEvidence('user-1', output.scanId, day95),
    ).toBeNull();
    const listDay95 = await repo.listUserScans({
      firebaseUid: 'user-1',
      now: day95,
    });
    expect(listDay95.items).toHaveLength(0);
  });

  it('supports deterministic pagination, sorting, filtering, and max page size enforcement', async () => {
    await repo.persistUrlScan(
      'user-1',
      makeScanOutput({
        scanId: '11111111-1111-4111-8111-111111111111',
        verdict: 'SAFE',
        evidenceSummary: [],
        createdAt: '2026-11-30T10:00:00.000Z',
      }),
    );
    await repo.persistUrlScan(
      'user-1',
      makeScanOutput({
        scanId: '22222222-2222-4222-8222-222222222222',
        verdict: 'MALICIOUS',
        createdAt: '2026-11-30T10:00:00.000Z', // same timestamp -> _id tie-breaker
      }),
    );
    await repo.persistUrlScan(
      'user-1',
      makeScanOutput({
        scanId: '33333333-3333-4333-8333-333333333333',
        verdict: 'SUSPICIOUS',
        createdAt: '2026-11-30T11:00:00.000Z',
      }),
    );

    const page1 = await repo.listUserScans({
      firebaseUid: 'user-1',
      page: 1,
      limit: 2,
      now: new Date('2026-12-01T00:00:00.000Z'),
    });
    expect(page1.items.map((i) => i.scanId)).toEqual([
      '33333333-3333-4333-8333-333333333333',
      '22222222-2222-4222-8222-222222222222',
    ]);
    expect(page1.pagination).toEqual({
      page: 1,
      limit: 2,
      totalItems: 3,
      totalPages: 2,
      hasNextPage: true,
      hasPreviousPage: false,
    });

    const filtered = await repo.listUserScans({
      firebaseUid: 'user-1',
      verdict: 'SAFE',
      now: new Date('2026-12-01T00:00:00.000Z'),
    });
    expect(filtered.items).toHaveLength(1);
    expect(filtered.items[0]?.scanId).toBe(
      '11111111-1111-4111-8111-111111111111',
    );

    await expect(
      repo.listUserScans({
        firebaseUid: 'user-1',
        limit: MAX_SCAN_PAGE_SIZE + 1,
      }),
    ).rejects.toThrow(RangeError);
  });

  it('deletes single scan and associated evidence scoped by owner, and bulk deletes only target user', async () => {
    const scanA = makeScanOutput({
      scanId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
    });
    const scanB = makeScanOutput({
      scanId: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
    });
    const scanOther = makeScanOutput({
      scanId: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
    });

    await repo.persistUrlScan('user-1', scanA);
    await repo.persistUrlScan('user-1', scanB);
    await repo.persistUrlScan('user-2', scanOther);

    const now = new Date('2026-12-01T00:00:00.000Z');
    // Cross-user delete fails silently (deleted: false)
    expect(
      await repo.deleteUserScan('user-2', scanA.scanId, now),
    ).toEqual({ scanId: scanA.scanId, deleted: false });

    // Owner single delete removes scanA + its evidence
    expect(
      await repo.deleteUserScan('user-1', scanA.scanId, now),
    ).toEqual({ scanId: scanA.scanId, deleted: true });
    expect(
      await repo.deleteUserScan('user-1', scanA.scanId, now),
    ).toEqual({ scanId: scanA.scanId, deleted: false });

    // Bulk delete for user-1 removes scanB only, leaving user-2 untouched
    const bulkRes = await repo.deleteAllUserScans('user-1');
    expect(bulkRes).toEqual({
      deletedScansCount: 1,
      deletedEvidenceCount: 1,
    });
    expect(harness.scans).toHaveLength(1);
    expect(harness.scans[0]?.firebaseUid).toBe('user-2');
    expect(harness.evidences).toHaveLength(1);
    expect(harness.evidences[0]?.firebaseUid).toBe('user-2');
  });

  it('persists MESSAGE scans with messageSummary, strips indicatorValue, and enforces ownership/TTL', async () => {
    harness.setSessionMode('transaction');
    const msgScanId = 'aaaaaaaa-1111-4222-8333-444444444444';
    const createdAt = '2026-11-30T12:00:00.000Z';

    const persisted = await repo.persistMessageScan('user-msg-1', {
      scanId: msgScanId,
      scanType: 'MESSAGE',
      verdict: 'MALICIOUS',
      assessmentLevel: 'LOW_COVERAGE',
      messageSummary: {
        channel: 'sms',
        characterLength: 120,
        extractedUrlCount: 1,
        scannedUrlCount: 1,
        malformedOrBlockedUrlCount: 0,
        detectedCategories: ['URGENCY', 'CREDENTIAL_REQUEST'],
      },
      evidenceSummary: [
        {
          source: 'message-heuristics',
          origin: 'LOCAL',
          indicatorType: 'MESSAGE_PATTERN',
          indicatorValue: 'should-never-persist',
          severity: 'HIGH',
          confidence: 'HIGH',
          reliability: 'HIGH',
          timestamp: createdAt,
          explanation: 'Detected phishing combination.',
        },
      ],
      appliedRules: ['MESSAGE_CREDENTIAL_HARVESTING_COMBO'],
      explanation: 'Malicious phishing message.',
      providerStatus: [],
      createdAt,
    });

    expect(persisted.persisted).toBe(true);
    expect(persisted.scan.target).toBeUndefined();
    expect(persisted.scan.messageSummary?.channel).toBe('sms');
    expect(harness.evidences[0]?.sanitizedIndicatorValue).toBeUndefined();

    const detail = await repo.findScanWithEvidence(
      'user-msg-1',
      msgScanId,
      new Date('2026-12-01T00:00:00.000Z'),
    );
    expect(detail?.scan.messageSummary?.detectedCategories).toEqual([
      'URGENCY',
      'CREDENTIAL_REQUEST',
    ]);
    expect(detail?.evidence[0]?.indicatorValue).toBeUndefined();

    // Non-owner cannot read MESSAGE scan
    expect(
      await repo.findScanWithEvidence(
        'other-user',
        msgScanId,
        new Date('2026-12-01T00:00:00.000Z'),
      ),
    ).toBeNull();
  });

  it('persists aiExplanation atomically once, returns it on detail, and enforces ownership/expiry', async () => {
    const createdAt = '2026-11-30T10:00:00.000Z';
    const urlOutput = makeScanOutput({
      scanId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      createdAt,
    });
    await repo.persistUrlScan('user-ai-1', urlOutput);

    const legacyDetail = await repo.findScanWithEvidence(
      'user-ai-1',
      urlOutput.scanId,
      new Date('2026-12-01T00:00:00.000Z'),
    );
    expect(legacyDetail?.scan.aiExplanation).toBeUndefined();

    const firstExplanation = {
      riskLevel: 'HIGH' as const,
      generatedBy: 'ai' as const,
      providerName: 'gemini',
      generatedAt: '2026-12-01T01:00:00.000Z',
      explanation: {
        summary: 'Multiple high-confidence engines flagged phishing activity.',
        keyFindings: ['VirusTotal reported malicious indicators.'],
        recommendedActions: ['Do not open the link or enter credentials.'],
        limitations: 'Based on provider telemetry available at scan time.',
      },
    };

    const saved = await repo.saveAIExplanationIfAbsent(
      'user-ai-1',
      urlOutput.scanId,
      firstExplanation,
      new Date('2026-12-01T00:00:00.000Z'),
    );
    expect(saved).toEqual(firstExplanation);

    // Second write must not overwrite the existing explanation
    const secondExplanation = {
      ...firstExplanation,
      providerName: 'groq',
      explanation: {
        ...firstExplanation.explanation,
        summary: 'Different summary that must not overwrite the original.',
      },
    };
    const afterSecond = await repo.saveAIExplanationIfAbsent(
      'user-ai-1',
      urlOutput.scanId,
      secondExplanation,
      new Date('2026-12-01T00:00:00.000Z'),
    );
    expect(afterSecond).toEqual(firstExplanation);

    // Detail read returns the persisted AI explanation and leaves verdict untouched
    const detail = await repo.findScanWithEvidence(
      'user-ai-1',
      urlOutput.scanId,
      new Date('2026-12-01T00:00:00.000Z'),
    );
    expect(detail?.scan.verdict).toBe('MALICIOUS');
    expect(detail?.scan.aiExplanation).toEqual(firstExplanation);

    // Non-owner and expired scans cannot persist an AI explanation
    expect(
      await repo.saveAIExplanationIfAbsent(
        'other-user',
        urlOutput.scanId,
        firstExplanation,
        new Date('2026-12-01T00:00:00.000Z'),
      ),
    ).toBeNull();
    expect(
      await repo.saveAIExplanationIfAbsent(
        'user-ai-1',
        urlOutput.scanId,
        firstExplanation,
        new Date('2027-04-01T00:00:00.000Z'),
      ),
    ).toBeNull();
  });

  it('rejects fallback or invalid aiExplanation payloads in repository and schema', async () => {
    const urlOutput = makeScanOutput({
      scanId: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
    });
    await repo.persistUrlScan('user-ai-2', urlOutput);

    await expect(
      repo.saveAIExplanationIfAbsent('user-ai-2', urlOutput.scanId, {
        riskLevel: 'HIGH',
        generatedBy: 'fallback' as unknown as 'ai',
        providerName: 'deterministic-template',
        generatedAt: '2026-12-01T01:00:00.000Z',
        explanation: {
          summary: 'Fallback explanation must not be persisted.',
          keyFindings: ['Fallback finding.'],
          recommendedActions: ['Verify manually.'],
          limitations: 'Template fallback only.',
        },
      }),
    ).rejects.toMatchObject({ code: 'INVALID_INPUT' });

    const invalidSchemaDoc = new ScanModel({
      scanId: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
      firebaseUid: 'user-ai-2',
      scanType: 'URL',
      verdict: 'SAFE',
      assessmentLevel: 'HIGH_COVERAGE',
      target: {
        sanitizedUrl: 'https://example.com/',
        hostname: 'example.com',
        originalScheme: 'https',
        port: '',
        isIpLiteral: false,
        redactedQueryParams: [],
      },
      evidenceCount: 0,
      providerStatus: [],
      appliedRules: ['SAFE_MINIMUM_EVIDENCE_MET'],
      explanation: 'Safe.',
      createdAt: new Date('2026-11-30T10:00:00.000Z'),
      expiresAt: new Date(
        new Date('2026-11-30T10:00:00.000Z').getTime() + 90 * 86_400_000,
      ),
      aiExplanation: {
        riskLevel: 'LOW',
        generatedBy: 'ai',
        providerName: 'gemini',
        generatedAt: new Date('2026-12-01T01:00:00.000Z'),
        explanation: {
          summary: 'short',
          keyFindings: [],
          recommendedActions: ['Proceed normally.'],
          limitations: 'Valid limitation.',
        },
      },
    });
    expect(invalidSchemaDoc.validateSync()).toBeDefined();
  });

  it('persists FILE scans with fileSummary, enforces schema exclusivity, and omits filename/sha256', async () => {
    const fileScanId = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd';
    const createdAt = '2026-11-30T10:00:00.000Z';

    const persisted = await repo.persistFileScan('user-file-1', {
      scanId: fileScanId,
      scanType: 'FILE',
      verdict: 'SUSPICIOUS',
      assessmentLevel: 'INSUFFICIENT_EVIDENCE',
      fileSummary: {
        fileExtension: 'pdf',
        detectedMimeType: 'application/pdf',
        sizeBytes: 2048,
        staticIndicators: ['PDF_JAVASCRIPT'],
        hashLookupPerformed: false,
      },
      evidenceSummary: [
        {
          source: 'file-static-analyzer',
          origin: 'LOCAL',
          indicatorType: 'STATIC_INDICATOR',
          indicatorValue: 'PDF_JAVASCRIPT',
          severity: 'MEDIUM',
          confidence: 'MEDIUM',
          reliability: 'MEDIUM',
          timestamp: createdAt,
          explanation: 'PDF structure contains embedded JavaScript action markers.',
        },
      ],
      appliedRules: ['SUSPICIOUS_INDICATORS_PRESENT'],
      explanation: 'Suspicious PDF static indicators observed.',
      providerStatus: [],
      createdAt,
    });

    expect(persisted.persisted).toBe(true);
    expect(persisted.scan.target).toBeUndefined();
    expect(persisted.scan.messageSummary).toBeUndefined();
    expect(persisted.scan.fileSummary).toEqual({
      fileExtension: 'pdf',
      detectedMimeType: 'application/pdf',
      sizeBytes: 2048,
      staticIndicators: ['PDF_JAVASCRIPT'],
      hashLookupPerformed: false,
    });

    const detail = await repo.findScanWithEvidence(
      'user-file-1',
      fileScanId,
      new Date('2026-12-01T00:00:00.000Z'),
    );
    expect(detail?.scan.fileSummary?.fileExtension).toBe('pdf');
    expect(detail?.evidence[0]?.indicatorValue).toBe('PDF_JAVASCRIPT');

    // Non-owner cannot read FILE scan
    expect(
      await repo.findScanWithEvidence(
        'other-user',
        fileScanId,
        new Date('2026-12-01T00:00:00.000Z'),
      ),
    ).toBeNull();

    // Schema forbids fileSummary on URL/MESSAGE and forbids target on FILE
    const invalidFileWithTarget = new ScanModel({
      scanId: 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee',
      firebaseUid: 'user-file-1',
      scanType: 'FILE',
      verdict: 'INCONCLUSIVE',
      assessmentLevel: 'INSUFFICIENT_EVIDENCE',
      target: {
        sanitizedUrl: 'https://example.com/',
        hostname: 'example.com',
        originalScheme: 'https',
        port: '',
        isIpLiteral: false,
        redactedQueryParams: [],
      },
      fileSummary: {
        fileExtension: 'pdf',
        detectedMimeType: 'application/pdf',
        sizeBytes: 100,
        staticIndicators: [],
        hashLookupPerformed: false,
      },
      evidenceCount: 0,
      providerStatus: [],
      appliedRules: ['NO_PROVIDER_EVIDENCE'],
      explanation: 'Inconclusive.',
      createdAt: new Date(createdAt),
      expiresAt: new Date(Date.parse(createdAt) + 90 * 86_400_000),
    });
    expect(invalidFileWithTarget.validateSync()).toBeDefined();

    const invalidUrlWithFileSummary = new ScanModel({
      scanId: 'ffffffff-ffff-4fff-8fff-ffffffffffff',
      firebaseUid: 'user-file-1',
      scanType: 'URL',
      verdict: 'INCONCLUSIVE',
      assessmentLevel: 'INSUFFICIENT_EVIDENCE',
      target: {
        sanitizedUrl: 'https://example.com/',
        hostname: 'example.com',
        originalScheme: 'https',
        port: '',
        isIpLiteral: false,
        redactedQueryParams: [],
      },
      fileSummary: {
        fileExtension: 'pdf',
        detectedMimeType: 'application/pdf',
        sizeBytes: 100,
        staticIndicators: [],
        hashLookupPerformed: false,
      },
      evidenceCount: 0,
      providerStatus: [],
      appliedRules: ['NO_PROVIDER_EVIDENCE'],
      explanation: 'Inconclusive.',
      createdAt: new Date(createdAt),
      expiresAt: new Date(Date.parse(createdAt) + 90 * 86_400_000),
    });
    expect(invalidUrlWithFileSummary.validateSync()).toBeDefined();
  });
});
