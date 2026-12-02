import express from 'express';
import type { AddressInfo } from 'node:net';
import type { DecodedIdToken } from 'firebase-admin/auth';
import type { Model } from 'mongoose';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import type { ThreatIntelProvider } from '../../src/domain/threat/threatProvider.interface.js';
import { globalErrorHandler } from '../../src/middleware/errorHandler.js';
import type { UserDocument } from '../../src/models/user.model.js';
import {
  ScanPersistenceError,
  type DeleteAllScansResult,
  type DeleteScanResult,
  type GetScanDetailResult,
  type ListScansQuery,
  type PaginatedScansResult,
  type PersistedEvidenceRecord,
  type PersistedScanRecord,
  type PersistScanResult,
} from '../../src/repositories/scan.repository.js';
import {
  createBulkDeleteRateLimiter,
  createScanUrlRateLimiter,
} from '../../src/routes/scan.routes.js';
import { startServer } from '../../src/server.js';
import { MockThreatIntelProvider } from '../../src/services/threat/mockThreatProvider.js';
import {
  ScanApplicationService,
  type ScanApplicationRepository,
} from '../../src/services/threat/scanApplication.service.js';
import {
  UrlScanService,
  type UrlScanOutput,
} from '../../src/services/threat/urlScan.service.js';

interface StoredUser extends UserDocument {
  _id: string;
}

function createInMemoryUserModel() {
  const store = new Map<string, StoredUser>();

  return {
    seedUser(user: Partial<StoredUser> & { firebaseUid: string; email: string }) {
      const now = new Date();
      store.set(user.firebaseUid, {
        _id: `id-${user.firebaseUid}`,
        firebaseUid: user.firebaseUid,
        email: user.email.toLowerCase(),
        role: user.role ?? 'user',
        status: user.status ?? 'active',
        createdAt: user.createdAt ?? now,
        updatedAt: user.updatedAt ?? now,
      });
    },
    clear() {
      store.clear();
    },
    findOne(query: { firebaseUid?: string }) {
      return {
        async lean() {
          if (!query.firebaseUid) return null;
          return store.get(query.firebaseUid) ?? null;
        },
      };
    },
  } as unknown as Model<UserDocument> & {
    seedUser: (
      user: Partial<StoredUser> & { firebaseUid: string; email: string },
    ) => void;
    clear: () => void;
  };
}

interface StoredApiScan {
  _id: number;
  uid: string;
  scan: PersistedScanRecord;
  evidence: PersistedEvidenceRecord[];
}

function createInMemoryPersistRepo() {
  const saved: Array<{ uid: string; output: UrlScanOutput }> = [];
  const records: StoredApiScan[] = [];
  let nextId = 1;
  let failNextPersistence = false;
  let failNextRead = false;
  let failNextDelete = false;

  const repo: ScanApplicationRepository & {
    saved: typeof saved;
    records: typeof records;
    seedRecord: (
      uid: string,
      scan: PersistedScanRecord,
      evidence?: PersistedEvidenceRecord[],
    ) => void;
    setFailNextPersistence: (val: boolean) => void;
    setFailNextRead: (val: boolean) => void;
    setFailNextDelete: (val: boolean) => void;
    clear: () => void;
  } = {
    saved,
    records,
    seedRecord(uid, scan, evidence = []) {
      records.push({
        _id: nextId++,
        uid,
        scan: structuredClone(scan),
        evidence: structuredClone(evidence),
      });
    },
    setFailNextPersistence(val: boolean) {
      failNextPersistence = val;
    },
    setFailNextRead(val: boolean) {
      failNextRead = val;
    },
    setFailNextDelete(val: boolean) {
      failNextDelete = val;
    },
    clear() {
      saved.length = 0;
      records.length = 0;
      nextId = 1;
      failNextPersistence = false;
      failNextRead = false;
      failNextDelete = false;
    },
    async persistUrlScan(
      firebaseUid: string,
      output: UrlScanOutput,
    ): Promise<PersistScanResult> {
      if (failNextPersistence) {
        failNextPersistence = false;
        throw new ScanPersistenceError(
          'PERSISTENCE_FAILED',
          'Simulated MongoDB failure',
        );
      }
      saved.push({ uid: firebaseUid, output });
      const createdMs = Date.parse(output.createdAt);
      const expiresAt = new Date(createdMs + 90 * 86_400_000).toISOString();
      const evExpiresAt = new Date(createdMs + 30 * 86_400_000).toISOString();
      const scan: PersistedScanRecord = {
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
      };
      const evidence: PersistedEvidenceRecord[] = output.evidenceSummary.map(
        (ev) => ({
          source: ev.source,
          origin: ev.origin ?? 'PROVIDER',
          indicatorType: ev.indicatorType,
          ...(ev.indicatorValue !== undefined
            ? { indicatorValue: ev.indicatorValue }
            : {}),
          severity: ev.severity,
          confidence: ev.confidence,
          reliability: ev.reliability,
          timestamp: ev.timestamp,
          explanation: ev.explanation,
          expiresAt: evExpiresAt,
        }),
      );
      records.push({ _id: nextId++, uid: firebaseUid, scan, evidence });
      return {
        persisted: true,
        scan: structuredClone(scan),
      };
    },
    async persistFileScan(firebaseUid, output) {
      const createdMs = Date.parse(output.createdAt);
      const expiresAt = new Date(createdMs + 90 * 86_400_000).toISOString();
      const scan: PersistedScanRecord = {
        scanId: output.scanId,
        scanType: 'FILE',
        verdict: output.verdict,
        assessmentLevel: output.assessmentLevel,
        fileSummary: output.fileSummary,
        evidenceCount: output.evidenceSummary.length,
        providerStatus: output.providerStatus,
        appliedRules: output.appliedRules,
        explanation: output.explanation,
        createdAt: output.createdAt,
        expiresAt,
      };
      records.push({ _id: nextId++, uid: firebaseUid, scan, evidence: [] });
      return { persisted: true, scan: structuredClone(scan) };
    },
    async listUserScans(query: ListScansQuery): Promise<PaginatedScansResult> {
      if (failNextRead) {
        failNextRead = false;
        throw new Error('MongoDB read failure mongodb+srv://secret');
      }
      const nowMs = (query.now ?? new Date()).getTime();
      const page = query.page ?? 1;
      const limit = query.limit ?? 20;
      const dir = query.sort === 'oldest' ? 1 : -1;

      const filtered = records
        .filter(
          (r) =>
            r.uid === query.firebaseUid &&
            Date.parse(r.scan.expiresAt) > nowMs &&
            (!query.verdict || r.scan.verdict === query.verdict) &&
            (!query.scanType || r.scan.scanType === query.scanType),
        )
        .sort((a, b) => {
          const diff =
            Date.parse(a.scan.createdAt) - Date.parse(b.scan.createdAt);
          if (diff !== 0) return diff * dir;
          return (a._id - b._id) * dir;
        });

      const totalItems = filtered.length;
      const totalPages = Math.max(1, Math.ceil(totalItems / limit));
      const paged = filtered.slice((page - 1) * limit, page * limit);

      return {
        items: paged.map(({ scan }) => ({
          scanId: scan.scanId,
          scanType: scan.scanType,
          verdict: scan.verdict,
          assessmentLevel: scan.assessmentLevel,
          target: scan.target,
          evidenceCount: scan.evidenceCount,
          createdAt: scan.createdAt,
          expiresAt: scan.expiresAt,
        })),
        pagination: {
          page,
          limit,
          totalItems,
          totalPages,
          hasNextPage: page * limit < totalItems,
          hasPreviousPage: page > 1,
        },
      };
    },
    async findScanWithEvidence(
      firebaseUid: string,
      scanId: string,
      now: Date = new Date(),
    ): Promise<GetScanDetailResult | null> {
      if (failNextRead) {
        failNextRead = false;
        throw new Error('MongoDB detail failure mongodb+srv://secret');
      }
      const nowMs = now.getTime();
      const found = records.find(
        (r) =>
          r.uid === firebaseUid &&
          r.scan.scanId === scanId &&
          Date.parse(r.scan.expiresAt) > nowMs,
      );
      if (!found) return null;

      if (found.scan.evidenceCount === 0) {
        return {
          scan: structuredClone(found.scan),
          evidence: [],
          evidenceAvailable: true,
          evidenceRetentionExpired: false,
        };
      }

      const activeEvidence = found.evidence.filter(
        (ev) => Date.parse(ev.expiresAt) > nowMs,
      );
      const expired = activeEvidence.length === 0;
      return {
        scan: structuredClone(found.scan),
        evidence: structuredClone(activeEvidence),
        evidenceAvailable: !expired,
        evidenceRetentionExpired: expired,
      };
    },
    async saveAIExplanationIfAbsent(
      firebaseUid: string,
      scanId: string,
      aiExplanation,
      now: Date = new Date(),
    ) {
      const nowMs = now.getTime();
      const found = records.find(
        (r) =>
          r.uid === firebaseUid &&
          r.scan.scanId === scanId &&
          Date.parse(r.scan.expiresAt) > nowMs,
      );
      if (!found) return null;
      if (!found.scan.aiExplanation) {
        found.scan.aiExplanation = structuredClone(aiExplanation);
      }
      return structuredClone(found.scan.aiExplanation);
    },
    async deleteUserScan(
      firebaseUid: string,
      scanId: string,
      now: Date = new Date(),
    ): Promise<DeleteScanResult> {
      if (failNextDelete) {
        failNextDelete = false;
        throw new Error('MongoDB delete failure mongodb+srv://secret');
      }
      const nowMs = now.getTime();
      const idx = records.findIndex(
        (r) =>
          r.uid === firebaseUid &&
          r.scan.scanId === scanId &&
          Date.parse(r.scan.expiresAt) > nowMs,
      );
      if (idx === -1) {
        return { scanId, deleted: false };
      }
      records.splice(idx, 1);
      return { scanId, deleted: true };
    },
    async deleteAllUserScans(
      firebaseUid: string,
    ): Promise<DeleteAllScansResult> {
      if (failNextDelete) {
        failNextDelete = false;
        throw new Error('MongoDB bulk delete failure mongodb+srv://secret');
      }
      let deletedScansCount = 0;
      let deletedEvidenceCount = 0;
      for (let i = records.length - 1; i >= 0; i--) {
        if (records[i]?.uid === firebaseUid) {
          deletedScansCount += 1;
          deletedEvidenceCount += records[i]!.evidence.length;
          records.splice(i, 1);
        }
      }
      return { deletedScansCount, deletedEvidenceCount };
    },
  };

  return repo;
}

describe('POST /api/v1/scans/url HTTP API integration', () => {
  const env = parseEnv({
    MONGODB_URI: 'mongodb://localhost:27017/cybershield_test',
    NODE_ENV: 'test',
    RATE_LIMIT_MAX: '1000',
  });

  const userModel = createInMemoryUserModel();
  const scanRepo = createInMemoryPersistRepo();

  let hangingAbortObserved = false;
  const mockProvider = new MockThreatIntelProvider({
    name: 'mock-provider',
    scenarioByHost: {
      'safe.example': 'SAFE_CLEAN',
      'evil.example': 'MALICIOUS_STRONG',
      'suspect.example': 'SUSPICIOUS_LOW',
      'unavailable.example': 'UNAVAILABLE',
    },
    defaultScenario: 'SAFE_CLEAN',
  });

  const testProvider: ThreatIntelProvider = {
    name: 'mock-provider',
    async analyzeUrl(input, signal) {
      if (input.hostname === 'hang.example') {
        return new Promise((_resolve, reject) => {
          signal?.addEventListener(
            'abort',
            () => {
              hangingAbortObserved = true;
              const err = new Error('Aborted');
              err.name = 'AbortError';
              reject(err);
            },
            { once: true },
          );
        });
      }
      return mockProvider.analyzeUrl(input, signal);
    },
  };

  const tokenMap = new Map<string, DecodedIdToken>();
  const verifyTokenFn = async (
    token: string,
    checkRevoked: boolean,
  ): Promise<DecodedIdToken> => {
    expect(checkRevoked).toBe(true);
    const decoded = tokenMap.get(token);
    if (!decoded) {
      throw new Error('Invalid or revoked token');
    }
    return decoded;
  };

  let baseUrl = '';
  let server: ReturnType<ReturnType<typeof createApp>['listen']>;

  beforeAll(async () => {
    const app = createApp(env, {
      verifyTokenFn,
      userModel,
      scanProviders: [testProvider],
      scanRepository: scanRepo,
      scanRateLimitMax: 100,
      bulkDeleteRateLimitMax: 100,
    });
    server = await new Promise((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });
    const addr = server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  });

  beforeEach(() => {
    userModel.clear();
    scanRepo.clear();
    tokenMap.clear();
    hangingAbortObserved = false;

    userModel.seedUser({
      firebaseUid: 'uid-active-1',
      email: 'user1@example.com',
      status: 'active',
    });
    userModel.seedUser({
      firebaseUid: 'uid-active-2',
      email: 'user2@example.com',
      status: 'active',
    });
    userModel.seedUser({
      firebaseUid: 'uid-suspended',
      email: 'suspended@example.com',
      status: 'suspended',
    });
    userModel.seedUser({
      firebaseUid: 'uid-deleted',
      email: 'deleted@example.com',
      status: 'deleted',
    });

    tokenMap.set('token-active-1', {
      uid: 'uid-active-1',
      email: 'user1@example.com',
      email_verified: true,
    } as DecodedIdToken);
    tokenMap.set('token-active-2', {
      uid: 'uid-active-2',
      email: 'user2@example.com',
      email_verified: true,
    } as DecodedIdToken);
    tokenMap.set('token-unverified', {
      uid: 'uid-active-1',
      email: 'user1@example.com',
      email_verified: false,
    } as DecodedIdToken);
    tokenMap.set('token-no-profile', {
      uid: 'uid-unprovisioned',
      email: 'new@example.com',
      email_verified: true,
    } as DecodedIdToken);
    tokenMap.set('token-suspended', {
      uid: 'uid-suspended',
      email: 'suspended@example.com',
      email_verified: true,
    } as DecodedIdToken);
    tokenMap.set('token-deleted', {
      uid: 'uid-deleted',
      email: 'deleted@example.com',
      email_verified: true,
    } as DecodedIdToken);
  });

  async function postScan(
    body: unknown,
    token?: string,
    signal?: AbortSignal,
  ) {
    return fetch(`${baseUrl}/api/v1/scans/url`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify(body),
      signal,
    });
  }

  describe('Authentication & account enforcement', () => {
    it('rejects missing, invalid, or revoked tokens with 401', async () => {
      const missingRes = await postScan({ url: 'https://safe.example/' });
      expect(missingRes.status).toBe(401);
      expect(((await missingRes.json()) as { error: { code: string } }).error.code).toBe('AUTH_001');

      const invalidRes = await postScan(
        { url: 'https://safe.example/' },
        'revoked-token',
      );
      expect(invalidRes.status).toBe(401);
      expect(((await invalidRes.json()) as { error: { code: string } }).error.code).toBe('AUTH_002');
    });

    it('rejects unverified email with 403 AUTH_004', async () => {
      const res = await postScan(
        { url: 'https://safe.example/' },
        'token-unverified',
      );
      expect(res.status).toBe(403);
      expect(((await res.json()) as { error: { code: string } }).error.code).toBe('AUTH_004');
    });

    it('rejects missing user profile with 404 USER_001', async () => {
      const res = await postScan(
        { url: 'https://safe.example/' },
        'token-no-profile',
      );
      expect(res.status).toBe(404);
      expect(((await res.json()) as { error: { code: string } }).error.code).toBe('USER_001');
    });

    it('rejects suspended and deleted accounts with 403 AUTH_005', async () => {
      for (const token of ['token-suspended', 'token-deleted']) {
        const res = await postScan({ url: 'https://safe.example/' }, token);
        expect(res.status).toBe(403);
        expect(((await res.json()) as { error: { code: string } }).error.code).toBe('AUTH_005');
      }
    });
  });

  describe('Request & URL validation', () => {
    it.each([
      { label: 'missing url', body: {} },
      { label: 'empty url', body: { url: '   ' } },
      { label: 'url > 2048 chars', body: { url: `https://safe.example/${'a'.repeat(2040)}` } },
      { label: 'unexpected verdict field', body: { url: 'https://safe.example/', verdict: 'SAFE' } },
      { label: 'unexpected firebaseUid field', body: { url: 'https://safe.example/', firebaseUid: 'spoofed' } },
    ])('rejects $label with 400 VAL_001', async ({ body }) => {
      const res = await postScan(body, 'token-active-1');
      expect(res.status).toBe(400);
      expect(((await res.json()) as { error: { code: string } }).error.code).toBe('VAL_001');
    });

    it.each([
      'not-a-valid-url',
      'javascript:alert(1)',
      'https://user:pass@safe.example/login',
      'http://127.0.0.1/admin?token=secret123',
      'http://169.254.169.254/latest/meta-data/',
    ])('rejects invalid/SSRF URL (%s) with 400 SCAN_001 without echoing raw URL', async (badUrl) => {
      const res = await postScan({ url: badUrl }, 'token-active-1');
      const text = await res.text();
      const parsed = JSON.parse(text) as { error: { code: string } };

      expect(res.status).toBe(400);
      expect(parsed.error.code).toBe('SCAN_001');
      expect(text).not.toContain('secret123');
      expect(text).not.toContain('user:pass');
      expect(text).not.toContain('169.254.169.254');
    });
  });

  describe('Per-user rate limiting', () => {
    it('allows 5 requests per user, rejects 6th with 429 RATE_001, and isolates separate users', async () => {
      // Use a dedicated app instance so rate limit state is isolated to this test
      const rlApp = createApp(env, {
        verifyTokenFn,
        userModel,
        scanProviders: [testProvider],
        scanRepository: scanRepo,
        scanRateLimitWindowMs: 60_000,
        scanRateLimitMax: 5,
      });
      const rlServer = await new Promise<ReturnType<typeof rlApp.listen>>(
        (resolve) => {
          const s = rlApp.listen(0, '127.0.0.1', () => resolve(s));
        },
      );
      const addr = rlServer.address() as AddressInfo;
      const rlUrl = `http://127.0.0.1:${addr.port}/api/v1/scans/url`;

      try {
        for (let i = 0; i < 5; i++) {
          const res = await fetch(rlUrl, {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              Authorization: 'Bearer token-active-1',
            },
            body: JSON.stringify({ url: 'https://safe.example/' }),
          });
          expect(res.status).toBe(201);
        }

        const sixthRes = await fetch(rlUrl, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: 'Bearer token-active-1',
          },
          body: JSON.stringify({ url: 'https://safe.example/' }),
        });
        expect(sixthRes.status).toBe(429);
        expect(
          ((await sixthRes.json()) as { error: { code: string } }).error.code,
        ).toBe('RATE_001');

        // Different authenticated UID has an independent quota
        const user2Res = await fetch(rlUrl, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: 'Bearer token-active-2',
          },
          body: JSON.stringify({ url: 'https://safe.example/' }),
        });
        expect(user2Res.status).toBe(201);
      } finally {
        await new Promise<void>((resolve, reject) => {
          rlServer.close((err) => (err ? reject(err) : resolve()));
        });
      }
    });
  });

  describe('Scan verdicts, persistence failure & privacy', () => {
    it.each([
      { url: 'https://safe.example/', expectedVerdict: 'SAFE' },
      { url: 'https://evil.example/', expectedVerdict: 'MALICIOUS' },
      { url: 'https://suspect.example/', expectedVerdict: 'SUSPICIOUS' },
      { url: 'https://unavailable.example/', expectedVerdict: 'INCONCLUSIVE' },
    ])('returns 201 Created with persisted: true and $expectedVerdict verdict', async ({ url, expectedVerdict }) => {
      const res = await postScan({ url }, 'token-active-1');
      const body = (await res.json()) as {
        success: boolean;
        data: { verdict: string; persisted: boolean; expiresAt?: string };
      };

      expect(res.status).toBe(201);
      expect(body.success).toBe(true);
      expect(body.data.verdict).toBe(expectedVerdict);
      expect(body.data.persisted).toBe(true);
      expect(typeof body.data.expiresAt).toBe('string');
      expect(scanRepo.saved[0]?.uid).toBe('uid-active-1');
    });

    it('returns 200 OK with persisted: false, static warning, omitted expiresAt, and preserved MALICIOUS verdict on persistence failure', async () => {
      scanRepo.setFailNextPersistence(true);
      const res = await postScan(
        { url: 'https://evil.example/' },
        'token-active-1',
      );
      const body = (await res.json()) as {
        success: boolean;
        data: {
          verdict: string;
          persisted: boolean;
          persistenceWarning?: string;
          expiresAt?: string;
        };
      };

      expect(res.status).toBe(200);
      expect(body.success).toBe(true);
      expect(body.data.verdict).toBe('MALICIOUS');
      expect(body.data.persisted).toBe(false);
      expect(body.data.persistenceWarning).toBe(
        'Scan completed, but history could not be saved. This result may not appear in scan history.',
      );
      expect('expiresAt' in body.data).toBe(false);
    });

    it('never leaks raw URL, sensitive query tokens, fragments, or MongoDB _id in response or logs', async () => {
      const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
      const infoSpy = vi.spyOn(console, 'info').mockImplementation(() => {});
      const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
      const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});

      try {
        const res = await postScan(
          {
            url: 'https://safe.example/cb?token=topsecret123&page=2#access_token=fragsecret',
          },
          'token-active-1',
        );
        const text = await res.text();
        const body = JSON.parse(text) as {
          data: { target: { sanitizedUrl: string } };
        };

        expect(res.status).toBe(201);
        expect(body.data.target.sanitizedUrl).toBe(
          'https://safe.example/cb?token=%5BREDACTED%5D&page=2',
        );
        expect(text).not.toContain('topsecret123');
        expect(text).not.toContain('fragsecret');
        expect(text).not.toContain('#');
        expect(text).not.toContain('"_id"');

        const allLogged = [
          ...logSpy.mock.calls,
          ...infoSpy.mock.calls,
          ...errorSpy.mock.calls,
          ...warnSpy.mock.calls,
        ]
          .flat()
          .join(' ');
        expect(allLogged).not.toContain('topsecret123');
        expect(allLogged).not.toContain('fragsecret');
      } finally {
        logSpy.mockRestore();
        infoSpy.mockRestore();
        errorSpy.mockRestore();
        warnSpy.mockRestore();
      }
    });
  });

  describe('Client-disconnect cancellation & production provider safety', () => {
    it('aborts active scan work and skips persistence when HTTP client disconnects mid-scan', async () => {
      const controller = new AbortController();
      setTimeout(() => controller.abort(), 25);

      await expect(
        postScan(
          { url: 'https://hang.example/' },
          'token-active-1',
          controller.signal,
        ),
      ).rejects.toThrow();

      await new Promise((resolve) => setTimeout(resolve, 25));
      expect(hangingAbortObserved).toBe(true);
      expect(scanRepo.saved).toHaveLength(0);
    });

    it('does not trigger cancellation during normal completed response', async () => {
      const res = await postScan(
        { url: 'https://safe.example/' },
        'token-active-1',
      );
      expect(res.status).toBe(201);
      expect(hangingAbortObserved).toBe(false);
    });

    it('allows production startup with VirusTotal disabled (returning INCONCLUSIVE), while rejecting MockThreatIntelProvider or unverified scanApplicationService', async () => {
      const prodEnv = parseEnv({
        MONGODB_URI: 'mongodb://localhost:27017/cybershield_prod',
        NODE_ENV: 'production',
      });

      const prodApp = createApp(prodEnv, {
        verifyTokenFn,
        userModel,
        scanRepository: scanRepo,
      });
      const prodServer = await new Promise<
        ReturnType<typeof prodApp.listen>
      >((resolve) => {
        const s = prodApp.listen(0, '127.0.0.1', () => resolve(s));
      });
      try {
        const addr = prodServer.address() as AddressInfo;
        const res = await fetch(`http://127.0.0.1:${addr.port}/api/v1/scans/url`, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            authorization: 'Bearer token-active-1',
          },
          body: JSON.stringify({ url: 'https://example.com' }),
        });
        expect(res.status).toBe(201);
        const body = (await res.json()) as {
          success: boolean;
          data: { verdict: string; appliedRules: string[] };
        };
        expect(body.success).toBe(true);
        expect(body.data.verdict).toBe('INCONCLUSIVE');
        expect(body.data.appliedRules).toContain('NO_PROVIDER_EVIDENCE');
      } finally {
        await new Promise<void>((resolve, reject) => {
          prodServer.close((err) => (err ? reject(err) : resolve()));
        });
      }

      expect(() =>
        createApp(prodEnv, {
          verifyTokenFn,
          userModel,
          scanProviders: [],
          scanRepository: scanRepo,
        }),
      ).not.toThrow();

      expect(() =>
        createApp(prodEnv, {
          verifyTokenFn,
          userModel,
          scanProviders: [new MockThreatIntelProvider()],
          scanRepository: scanRepo,
        }),
      ).toThrow(/MockThreatIntelProvider is not permitted in production/);

      const opaqueService = new ScanApplicationService({
        urlScanService: new UrlScanService({
          provider: new MockThreatIntelProvider(),
        }),
        scanRepository: scanRepo,
      });
      expect(() =>
        createApp(prodEnv, {
          verifyTokenFn,
          userModel,
          scanApplicationService: opaqueService,
        }),
      ).toThrow(/does not permit unverified scanApplicationService/);

      // startServer() boots cleanly in production without VirusTotal enabled
      const running = await startServer({
        loadEnvFn: () => ({
          ...parseEnv({
            MONGODB_URI: 'mongodb://localhost:27017/cybershield_prod',
            NODE_ENV: 'production',
          }),
          PORT: 0,
        }),
        initFirebaseFn: () => ({}),
        connectDbFn: async () => ({}),
        disconnectDbFn: async () => {},
      });
      await running.shutdown('SIGTERM');
    });

    it('defaults to MockThreatIntelProvider in development and allows it in test', () => {
      const devEnv = parseEnv({
        MONGODB_URI: 'mongodb://localhost:27017/cybershield_dev',
        NODE_ENV: 'development',
      });
      const testEnv = parseEnv({
        MONGODB_URI: 'mongodb://localhost:27017/cybershield_test',
        NODE_ENV: 'test',
      });

      expect(() =>
        createApp(devEnv, { verifyTokenFn, userModel, scanRepository: scanRepo }),
      ).not.toThrow();
      expect(() =>
        createApp(testEnv, {
          verifyTokenFn,
          userModel,
          scanProviders: [new MockThreatIntelProvider()],
          scanRepository: scanRepo,
        }),
      ).not.toThrow();
    });

    it('fails closed with 401 AUTH_001 when rate limiter is invoked without req.account.uid', async () => {
      const guardApp = express();
      guardApp.post('/limited', ...createScanUrlRateLimiter(), (_req, res) => {
        res.status(200).json({ ok: true });
      });
      guardApp.use(globalErrorHandler);

      const guardServer = await new Promise<
        ReturnType<typeof guardApp.listen>
      >((resolve) => {
        const s = guardApp.listen(0, '127.0.0.1', () => resolve(s));
      });
      const addr = guardServer.address() as AddressInfo;

      try {
        const res = await fetch(`http://127.0.0.1:${addr.port}/limited`, {
          method: 'POST',
        });
        const body = (await res.json()) as { error: { code: string } };
        expect(res.status).toBe(401);
        expect(body.error.code).toBe('AUTH_001');
      } finally {
        await new Promise<void>((resolve, reject) => {
          guardServer.close((err) => (err ? reject(err) : resolve()));
        });
      }
    });

    it('validates rate-limit configuration values and rejects production overrides', () => {
      for (const badVal of [
        0,
        -1,
        1.5,
        Number.NaN,
        Number.POSITIVE_INFINITY,
      ]) {
        expect(() =>
          createApp(env, {
            verifyTokenFn,
            userModel,
            scanProviders: [testProvider],
            scanRepository: scanRepo,
            scanRateLimitMax: badVal,
          }),
        ).toThrow(RangeError);

        expect(() =>
          createApp(env, {
            verifyTokenFn,
            userModel,
            scanProviders: [testProvider],
            scanRepository: scanRepo,
            scanRateLimitWindowMs: badVal,
          }),
        ).toThrow(RangeError);
      }

      const prodEnv = parseEnv({
        MONGODB_URI: 'mongodb://localhost:27017/cybershield_prod',
        NODE_ENV: 'production',
      });
      expect(() =>
        createApp(prodEnv, {
          verifyTokenFn,
          userModel,
          scanProviders: [testProvider],
          scanRepository: scanRepo,
          scanRateLimitMax: 10,
        }),
      ).toThrow(RangeError);

      expect(() =>
        createApp(prodEnv, {
          verifyTokenFn,
          userModel,
          scanProviders: [testProvider],
          scanRepository: scanRepo,
          scanRateLimitWindowMs: 1000,
        }),
      ).toThrow(RangeError);
    });
  });

  describe('GET /api/v1/scans (Scan History)', () => {
    function seedHistoryScan(
      uid: string,
      scanId: string,
      opts?: {
        verdict?: 'SAFE' | 'MALICIOUS' | 'SUSPICIOUS' | 'INCONCLUSIVE';
        scanType?: 'URL' | 'MESSAGE' | 'FILE';
        createdAt?: string;
        expiresAt?: string;
        evidenceCount?: number;
        evidence?: PersistedEvidenceRecord[];
      },
    ) {
      const createdAt = opts?.createdAt ?? new Date().toISOString();
      const expiresAt =
        opts?.expiresAt ??
        new Date(Date.now() + 90 * 86_400_000).toISOString();
      scanRepo.seedRecord(
        uid,
        {
          scanId,
          scanType: opts?.scanType ?? 'URL',
          verdict: opts?.verdict ?? 'SAFE',
          assessmentLevel: 'HIGH_COVERAGE',
          target: {
            sanitizedUrl: 'https://safe.example/path?token=%5BREDACTED%5D',
            hostname: 'safe.example',
            originalScheme: 'https',
            port: '',
            isIpLiteral: false,
            redactedQueryParams: ['token'],
          },
          evidenceCount: opts?.evidenceCount ?? (opts?.evidence?.length ?? 0),
          providerStatus: [
            {
              providerName: 'mock-provider',
              available: true,
              queryStatus: 'COMPLETED',
              errorCategory: 'NONE',
            },
          ],
          appliedRules: ['SAFE_MINIMUM_EVIDENCE_MET'],
          explanation: 'Static deterministic explanation.',
          createdAt,
          expiresAt,
        },
        opts?.evidence ?? [],
      );
    }

    it('enforces authentication, verified email, and active account status', async () => {
      expect((await fetch(`${baseUrl}/api/v1/scans`)).status).toBe(401);
      expect(
        (
          await fetch(`${baseUrl}/api/v1/scans`, {
            headers: { Authorization: 'Bearer token-unverified' },
          })
        ).status,
      ).toBe(403);
      expect(
        (
          await fetch(`${baseUrl}/api/v1/scans`, {
            headers: { Authorization: 'Bearer token-no-profile' },
          })
        ).status,
      ).toBe(404);
      expect(
        (
          await fetch(`${baseUrl}/api/v1/scans`, {
            headers: { Authorization: 'Bearer token-suspended' },
          })
        ).status,
      ).toBe(403);
    });

    it('supports default pagination, min/max limits, sorting, tie-breaking, filters, user isolation, and expiry exclusion', async () => {
      const tsSame = '2026-11-30T10:00:00.000Z';
      const tsNewer = '2026-11-30T11:00:00.000Z';

      seedHistoryScan('uid-active-1', '11111111-1111-4111-8111-111111111111', {
        verdict: 'SAFE',
        scanType: 'URL',
        createdAt: tsSame,
      });
      seedHistoryScan('uid-active-1', '22222222-2222-4222-8222-222222222222', {
        verdict: 'MALICIOUS',
        scanType: 'URL',
        createdAt: tsSame, // same timestamp -> _id tie-breaker
      });
      seedHistoryScan('uid-active-1', '33333333-3333-4333-8333-333333333333', {
        verdict: 'SUSPICIOUS',
        scanType: 'MESSAGE',
        createdAt: tsNewer,
      });
      seedHistoryScan('uid-active-1', '44444444-4444-4444-8444-444444444444', {
        verdict: 'SAFE',
        createdAt: '2025-01-01T00:00:00.000Z',
        expiresAt: '2025-04-01T00:00:00.000Z', // expired
      });
      seedHistoryScan('uid-active-2', '55555555-5555-4555-8555-555555555555', {
        verdict: 'SAFE',
        createdAt: tsNewer, // belongs to another user
      });

      // Default pagination & newest sorting with tie-breaker
      const defRes = await fetch(`${baseUrl}/api/v1/scans`, {
        headers: { Authorization: 'Bearer token-active-1' },
      });
      const defBody = (await defRes.json()) as {
        success: boolean;
        data: PaginatedScansResult;
      };
      expect(defRes.status).toBe(200);
      expect(defBody.data.pagination).toEqual({
        page: 1,
        limit: 20,
        totalItems: 3,
        totalPages: 1,
        hasNextPage: false,
        hasPreviousPage: false,
      });
      expect(defBody.data.items.map((i) => i.scanId)).toEqual([
        '33333333-3333-4333-8333-333333333333',
        '22222222-2222-4222-8222-222222222222',
        '11111111-1111-4111-8111-111111111111',
      ]);

      // Oldest sorting + limit=1 & max limit=50
      const oldestRes = await fetch(
        `${baseUrl}/api/v1/scans?page=1&limit=1&sort=oldest`,
        { headers: { Authorization: 'Bearer token-active-1' } },
      );
      const oldestBody = (await oldestRes.json()) as {
        data: PaginatedScansResult;
      };
      expect(oldestRes.status).toBe(200);
      expect(oldestBody.data.items.map((i) => i.scanId)).toEqual([
        '11111111-1111-4111-8111-111111111111',
      ]);

      const maxLimitRes = await fetch(`${baseUrl}/api/v1/scans?limit=50`, {
        headers: { Authorization: 'Bearer token-active-1' },
      });
      expect(maxLimitRes.status).toBe(200);

      // Verdict and scanType filters
      const filteredRes = await fetch(
        `${baseUrl}/api/v1/scans?verdict=MALICIOUS&scanType=URL`,
        { headers: { Authorization: 'Bearer token-active-1' } },
      );
      const filteredBody = (await filteredRes.json()) as {
        data: PaginatedScansResult;
      };
      expect(filteredRes.status).toBe(200);
      expect(filteredBody.data.items.map((i) => i.scanId)).toEqual([
        '22222222-2222-4222-8222-222222222222',
      ]);
    });

    it.each([
      'page=0',
      'page=-1',
      'page=1.5',
      'limit=0',
      'limit=51',
      'limit=2.5',
      'sort=random',
      'verdict=INVALID',
      'scanType=DNS',
      'firebaseUid=uid-active-2',
      'unknownParam=1',
    ])('rejects invalid or unknown query parameter (%s) with 400 VAL_001', async (qs) => {
      const res = await fetch(`${baseUrl}/api/v1/scans?${qs}`, {
        headers: { Authorization: 'Bearer token-active-1' },
      });
      const body = (await res.json()) as { error: { code: string } };
      expect(res.status).toBe(400);
      expect(body.error.code).toBe('VAL_001');
    });

    it('returns sanitized 500 SRV_001 when database read fails', async () => {
      scanRepo.setFailNextRead(true);
      const res = await fetch(`${baseUrl}/api/v1/scans`, {
        headers: { Authorization: 'Bearer token-active-1' },
      });
      const text = await res.text();
      const body = JSON.parse(text) as { error: { code: string } };

      expect(res.status).toBe(500);
      expect(body.error.code).toBe('SRV_001');
      expect(text).not.toContain('mongodb+srv');
    });
  });

  describe('GET /api/v1/scans/:scanId (Scan Details)', () => {
    const VALID_ID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
    const OTHER_USER_ID = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
    const EXPIRED_ID = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
    const MISSING_ID = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd';

    it('enforces authentication and rejects invalid UUID / UUID v1 with 400 VAL_001', async () => {
      expect((await fetch(`${baseUrl}/api/v1/scans/${VALID_ID}`)).status).toBe(
        401,
      );

      for (const badId of [
        'not-a-uuid',
        '11111111-1111-1111-8111-111111111111', // UUID v1
      ]) {
        const res = await fetch(`${baseUrl}/api/v1/scans/${badId}`, {
          headers: { Authorization: 'Bearer token-active-1' },
        });
        const body = (await res.json()) as { error: { code: string } };
        expect(res.status).toBe(400);
        expect(body.error.code).toBe('VAL_001');
      }
    });

    it('returns identical 404 SCAN_002 for missing, expired, and non-owned scans', async () => {
      const future = new Date(Date.now() + 90 * 86_400_000).toISOString();
      const nowIso = new Date().toISOString();

      scanRepo.seedRecord('uid-active-2', {
        scanId: OTHER_USER_ID,
        scanType: 'URL',
        verdict: 'SAFE',
        assessmentLevel: 'HIGH_COVERAGE',
        target: {
          sanitizedUrl: 'https://safe.example/',
          hostname: 'safe.example',
          originalScheme: 'https',
          port: '',
          isIpLiteral: false,
          redactedQueryParams: [],
        },
        evidenceCount: 0,
        providerStatus: [],
        appliedRules: ['SAFE_MINIMUM_EVIDENCE_MET'],
        explanation: 'Clean.',
        createdAt: nowIso,
        expiresAt: future,
      });

      scanRepo.seedRecord('uid-active-1', {
        scanId: EXPIRED_ID,
        scanType: 'URL',
        verdict: 'SAFE',
        assessmentLevel: 'HIGH_COVERAGE',
        target: {
          sanitizedUrl: 'https://safe.example/',
          hostname: 'safe.example',
          originalScheme: 'https',
          port: '',
          isIpLiteral: false,
          redactedQueryParams: [],
        },
        evidenceCount: 0,
        providerStatus: [],
        appliedRules: ['SAFE_MINIMUM_EVIDENCE_MET'],
        explanation: 'Clean.',
        createdAt: '2025-01-01T00:00:00.000Z',
        expiresAt: '2025-04-01T00:00:00.000Z',
      });

      const responses = await Promise.all([
        fetch(`${baseUrl}/api/v1/scans/${MISSING_ID}`, {
          headers: { Authorization: 'Bearer token-active-1' },
        }),
        fetch(`${baseUrl}/api/v1/scans/${EXPIRED_ID}`, {
          headers: { Authorization: 'Bearer token-active-1' },
        }),
        fetch(`${baseUrl}/api/v1/scans/${OTHER_USER_ID}`, {
          headers: { Authorization: 'Bearer token-active-1' },
        }),
      ]);

      const bodies = await Promise.all(responses.map((r) => r.json()));
      for (let i = 0; i < responses.length; i++) {
        expect(responses[i]?.status).toBe(404);
        expect(bodies[i]).toEqual({
          success: false,
          error: { code: 'SCAN_002', message: 'Scan not found' },
        });
      }
    });

    it('returns scan details with sanitized evidence explanation, and distinguishes zero-evidence vs expired-evidence', async () => {
      const future90 = new Date(Date.now() + 90 * 86_400_000).toISOString();
      const future30 = new Date(Date.now() + 30 * 86_400_000).toISOString();
      const past = '2025-02-01T00:00:00.000Z';
      const nowIso = new Date().toISOString();

      // 1. Active evidence
      scanRepo.seedRecord(
        'uid-active-1',
        {
          scanId: VALID_ID,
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
          evidenceCount: 1,
          providerStatus: [],
          appliedRules: ['STRONG_MALICIOUS_EVIDENCE'],
          explanation: 'Malicious verdict.',
          createdAt: nowIso,
          expiresAt: future90,
        },
        [
          {
            source: 'mock-provider',
            origin: 'PROVIDER',
            indicatorType: 'DOMAIN',
            indicatorValue: 'evil.example',
            severity: 'CRITICAL',
            confidence: 'HIGH',
            reliability: 'HIGH',
            timestamp: nowIso,
            explanation: 'Sanitized phishing explanation.',
            expiresAt: future30,
          },
        ],
      );

      const activeRes = await fetch(`${baseUrl}/api/v1/scans/${VALID_ID}`, {
        headers: { Authorization: 'Bearer token-active-1' },
      });
      const activeText = await activeRes.text();
      const activeBody = JSON.parse(activeText) as {
        success: boolean;
        data: {
          evidenceAvailable: boolean;
          evidenceRetentionExpired: boolean;
          evidenceSummary: Array<{ explanation: string }>;
        };
      };

      expect(activeRes.status).toBe(200);
      expect(activeBody.data.evidenceAvailable).toBe(true);
      expect(activeBody.data.evidenceRetentionExpired).toBe(false);
      expect(activeBody.data.evidenceSummary[0]?.explanation).toBe(
        'Sanitized phishing explanation.',
      );
      expect(activeText).not.toContain('"_id"');
      expect(activeText).not.toContain('"__v"');

      // 2. Zero-evidence scan
      const zeroId = 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee';
      scanRepo.seedRecord('uid-active-1', {
        scanId: zeroId,
        scanType: 'URL',
        verdict: 'SAFE',
        assessmentLevel: 'HIGH_COVERAGE',
        target: {
          sanitizedUrl: 'https://safe.example/',
          hostname: 'safe.example',
          originalScheme: 'https',
          port: '',
          isIpLiteral: false,
          redactedQueryParams: [],
        },
        evidenceCount: 0,
        providerStatus: [],
        appliedRules: ['SAFE_MINIMUM_EVIDENCE_MET'],
        explanation: 'Clean.',
        createdAt: nowIso,
        expiresAt: future90,
      });

      const zeroRes = await fetch(`${baseUrl}/api/v1/scans/${zeroId}`, {
        headers: { Authorization: 'Bearer token-active-1' },
      });
      const zeroBody = (await zeroRes.json()) as {
        data: {
          evidenceAvailable: boolean;
          evidenceRetentionExpired: boolean;
          evidenceSummary: unknown[];
        };
      };
      expect(zeroRes.status).toBe(200);
      expect(zeroBody.data.evidenceAvailable).toBe(true);
      expect(zeroBody.data.evidenceRetentionExpired).toBe(false);
      expect(zeroBody.data.evidenceSummary).toEqual([]);

      // 3. Expired evidence (scan still within 90d)
      const expEvId = 'ffffffff-ffff-4fff-8fff-ffffffffffff';
      scanRepo.seedRecord(
        'uid-active-1',
        {
          scanId: expEvId,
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
          evidenceCount: 1,
          providerStatus: [],
          appliedRules: ['STRONG_MALICIOUS_EVIDENCE'],
          explanation: 'Malicious verdict.',
          createdAt: nowIso,
          expiresAt: future90,
        },
        [
          {
            source: 'mock-provider',
            origin: 'PROVIDER',
            indicatorType: 'DOMAIN',
            severity: 'CRITICAL',
            confidence: 'HIGH',
            reliability: 'HIGH',
            timestamp: past,
            explanation: 'Expired.',
            expiresAt: past,
          },
        ],
      );

      const expEvRes = await fetch(`${baseUrl}/api/v1/scans/${expEvId}`, {
        headers: { Authorization: 'Bearer token-active-1' },
      });
      const expEvBody = (await expEvRes.json()) as {
        data: {
          evidenceAvailable: boolean;
          evidenceRetentionExpired: boolean;
          evidenceSummary: unknown[];
        };
      };
      expect(expEvRes.status).toBe(200);
      expect(expEvBody.data.evidenceAvailable).toBe(false);
      expect(expEvBody.data.evidenceRetentionExpired).toBe(true);
      expect(expEvBody.data.evidenceSummary).toEqual([]);
    });

    it('returns sanitized 500 SRV_001 when detail read fails', async () => {
      scanRepo.setFailNextRead(true);
      const res = await fetch(`${baseUrl}/api/v1/scans/${VALID_ID}`, {
        headers: { Authorization: 'Bearer token-active-1' },
      });
      const text = await res.text();
      const body = JSON.parse(text) as { error: { code: string } };

      expect(res.status).toBe(500);
      expect(body.error.code).toBe('SRV_001');
      expect(text).not.toContain('mongodb+srv');
    });
  });

  describe('DELETE /api/v1/scans/:scanId & DELETE /api/v1/scans (Deletion APIs)', () => {
    const SCAN_1 = '11111111-1111-4111-8111-111111111111';
    const SCAN_2 = '22222222-2222-4222-8222-222222222222';
    const OTHER_SCAN = '33333333-3333-4333-8333-333333333333';
    const EXPIRED_SCAN = '44444444-4444-4444-8444-444444444444';
    const MISSING_SCAN = '55555555-5555-4555-8555-555555555555';

    function seedOwnedScan(
      uid: string,
      scanId: string,
      opts?: { expiresAt?: string; evidenceCount?: number },
    ) {
      const nowIso = new Date().toISOString();
      const expiresAt =
        opts?.expiresAt ??
        new Date(Date.now() + 90 * 86_400_000).toISOString();
      const evCount = opts?.evidenceCount ?? 1;
      const evidence: PersistedEvidenceRecord[] = Array.from(
        { length: evCount },
        () => ({
          source: 'mock-provider',
          origin: 'PROVIDER' as const,
          indicatorType: 'DOMAIN',
          severity: 'HIGH' as const,
          confidence: 'HIGH' as const,
          reliability: 'MEDIUM' as const,
          timestamp: nowIso,
          explanation: 'Sanitized indicator.',
          expiresAt: new Date(Date.now() + 30 * 86_400_000).toISOString(),
        }),
      );
      scanRepo.seedRecord(
        uid,
        {
          scanId,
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
          evidenceCount: evCount,
          providerStatus: [],
          appliedRules: ['STRONG_MALICIOUS_EVIDENCE'],
          explanation: 'Malicious verdict.',
          createdAt: nowIso,
          expiresAt,
        },
        evidence,
      );
    }

    it('deletes a single owned scan and its evidence, then returns 404 SCAN_002 on repeat, missing, expired, or non-owned scans', async () => {
      seedOwnedScan('uid-active-1', SCAN_1, { evidenceCount: 2 });
      seedOwnedScan('uid-active-2', OTHER_SCAN, { evidenceCount: 1 });
      seedOwnedScan('uid-active-1', EXPIRED_SCAN, {
        expiresAt: '2025-04-01T00:00:00.000Z',
      });

      // Invalid UUID v4 -> 400 VAL_001
      const badUuidRes = await fetch(
        `${baseUrl}/api/v1/scans/11111111-1111-1111-8111-111111111111`,
        {
          method: 'DELETE',
          headers: { Authorization: 'Bearer token-active-1' },
        },
      );
      expect(badUuidRes.status).toBe(400);

      // Successful single delete -> 200 OK
      const delRes = await fetch(`${baseUrl}/api/v1/scans/${SCAN_1}`, {
        method: 'DELETE',
        headers: { Authorization: 'Bearer token-active-1' },
      });
      expect(delRes.status).toBe(200);
      expect(await delRes.json()).toEqual({
        success: true,
        data: { scanId: SCAN_1, deleted: true },
      });

      // Subsequent GET confirms scan + evidence are gone
      const getAfterRes = await fetch(`${baseUrl}/api/v1/scans/${SCAN_1}`, {
        headers: { Authorization: 'Bearer token-active-1' },
      });
      expect(getAfterRes.status).toBe(404);

      // Repeat, missing, expired, and non-owned all return identical 404 SCAN_002
      for (const targetId of [SCAN_1, MISSING_SCAN, EXPIRED_SCAN, OTHER_SCAN]) {
        const res = await fetch(`${baseUrl}/api/v1/scans/${targetId}`, {
          method: 'DELETE',
          headers: { Authorization: 'Bearer token-active-1' },
        });
        expect(res.status).toBe(404);
        expect(await res.json()).toEqual({
          success: false,
          error: { code: 'SCAN_002', message: 'Scan not found' },
        });
      }
    });

    it('bulk deletes only the authenticated user scans and evidence and returns accurate counts', async () => {
      seedOwnedScan('uid-active-1', SCAN_1, { evidenceCount: 2 });
      seedOwnedScan('uid-active-1', SCAN_2, { evidenceCount: 3 });
      seedOwnedScan('uid-active-2', OTHER_SCAN, { evidenceCount: 1 });

      const res = await fetch(`${baseUrl}/api/v1/scans`, {
        method: 'DELETE',
        headers: { Authorization: 'Bearer token-active-1' },
      });
      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({
        success: true,
        data: { deletedScansCount: 2, deletedEvidenceCount: 5 },
      });

      expect(scanRepo.records).toHaveLength(1);
      expect(scanRepo.records[0]?.uid).toBe('uid-active-2');
    });

    it('enforces bulk-delete rate limit (2 req / 5 min per UID) with independent user buckets', async () => {
      const rlApp = createApp(env, {
        verifyTokenFn,
        userModel,
        scanProviders: [testProvider],
        scanRepository: scanRepo,
      });
      const rlServer = await new Promise<ReturnType<typeof rlApp.listen>>(
        (resolve) => {
          const s = rlApp.listen(0, '127.0.0.1', () => resolve(s));
        },
      );
      const addr = rlServer.address() as AddressInfo;
      const rlUrl = `http://127.0.0.1:${addr.port}/api/v1/scans`;

      try {
        for (let i = 0; i < 2; i++) {
          const res = await fetch(rlUrl, {
            method: 'DELETE',
            headers: { Authorization: 'Bearer token-active-1' },
          });
          expect(res.status).toBe(200);
        }

        const thirdRes = await fetch(rlUrl, {
          method: 'DELETE',
          headers: { Authorization: 'Bearer token-active-1' },
        });
        expect(thirdRes.status).toBe(429);
        expect(
          ((await thirdRes.json()) as { error: { code: string } }).error.code,
        ).toBe('RATE_001');

        const user2Res = await fetch(rlUrl, {
          method: 'DELETE',
          headers: { Authorization: 'Bearer token-active-2' },
        });
        expect(user2Res.status).toBe(200);
      } finally {
        await new Promise<void>((resolve, reject) => {
          rlServer.close((err) => (err ? reject(err) : resolve()));
        });
      }
    });

    it('fails closed when bulk-delete rate limiter is invoked without req.account.uid and locks production config', async () => {
      const guardApp = express();
      guardApp.delete(
        '/bulk',
        ...createBulkDeleteRateLimiter(),
        (_req, res) => {
          res.status(200).json({ ok: true });
        },
      );
      guardApp.use(globalErrorHandler);

      const guardServer = await new Promise<
        ReturnType<typeof guardApp.listen>
      >((resolve) => {
        const s = guardApp.listen(0, '127.0.0.1', () => resolve(s));
      });
      const addr = guardServer.address() as AddressInfo;

      try {
        const res = await fetch(`http://127.0.0.1:${addr.port}/bulk`, {
          method: 'DELETE',
        });
        const body = (await res.json()) as { error: { code: string } };
        expect(res.status).toBe(401);
        expect(body.error.code).toBe('AUTH_001');
      } finally {
        await new Promise<void>((resolve, reject) => {
          guardServer.close((err) => (err ? reject(err) : resolve()));
        });
      }

      const prodEnv = parseEnv({
        MONGODB_URI: 'mongodb://localhost:27017/cybershield_prod',
        NODE_ENV: 'production',
      });
      expect(() =>
        createApp(prodEnv, {
          verifyTokenFn,
          userModel,
          scanProviders: [testProvider],
          scanRepository: scanRepo,
          bulkDeleteRateLimitMax: 5,
        }),
      ).toThrow(RangeError);
      expect(() =>
        createApp(prodEnv, {
          verifyTokenFn,
          userModel,
          scanProviders: [testProvider],
          scanRepository: scanRepo,
          bulkDeleteRateLimitWindowMs: 1000,
        }),
      ).toThrow(RangeError);
    });

    it('wires VirusTotalProvider with QuotaCachedThreatProvider in production when VIRUSTOTAL_ENABLED=true and valid key is provided', async () => {
      const vtApiKey = 'vt-prod-secret-key-999';
      const vtProdEnv = parseEnv({
        MONGODB_URI: 'mongodb://localhost:27017/cybershield_prod',
        NODE_ENV: 'production',
        VIRUSTOTAL_ENABLED: 'true',
        VIRUSTOTAL_API_KEY: vtApiKey,
        VIRUSTOTAL_RPM_LIMIT: '3',
        VIRUSTOTAL_DAILY_LIMIT: '400',
        VIRUSTOTAL_CACHE_TTL_MS: '900000',
      });

      const vtFetch = vi.fn<typeof fetch>(async () =>
        new Response(
          JSON.stringify({
            data: {
              attributes: {
                last_analysis_stats: {
                  malicious: 0,
                  suspicious: 0,
                  harmless: 65,
                  undetected: 5,
                },
              },
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
      );

      const vtApp = createApp(vtProdEnv, {
        verifyTokenFn,
        userModel,
        scanRepository: scanRepo,
        virusTotalFetchFn: vtFetch,
      });

      const vtServer = await new Promise<ReturnType<typeof vtApp.listen>>(
        (resolve) => {
          const s = vtApp.listen(0, '127.0.0.1', () => resolve(s));
        },
      );
      const addr = vtServer.address() as AddressInfo;
      const vtScanUrl = `http://127.0.0.1:${addr.port}/api/v1/scans/url`;

      try {
        // First scan hits mocked VirusTotal fetch
        const res1 = await fetch(vtScanUrl, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: 'Bearer token-active-1',
          },
          body: JSON.stringify({ url: 'https://vt-clean.example/' }),
        });
        const text1 = await res1.text();
        expect(res1.status).toBe(201);
        expect(JSON.parse(text1).data.verdict).toBe('SAFE');
        expect(text1).not.toContain(vtApiKey);
        expect(vtFetch).toHaveBeenCalledTimes(1);

        // Repeat scan for same URL is served by QuotaCachedThreatProvider cache
        const res2 = await fetch(vtScanUrl, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: 'Bearer token-active-1',
          },
          body: JSON.stringify({ url: 'https://vt-clean.example/' }),
        });
        expect(res2.status).toBe(201);
        expect(vtFetch).toHaveBeenCalledTimes(1);

        // 2 more distinct URLs hit VT (total 3 = RPM limit), 4th distinct URL is locally rate-limited (INCONCLUSIVE)
        await fetch(vtScanUrl, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: 'Bearer token-active-1',
          },
          body: JSON.stringify({ url: 'https://vt-2.example/' }),
        });
        await fetch(vtScanUrl, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: 'Bearer token-active-1',
          },
          body: JSON.stringify({ url: 'https://vt-3.example/' }),
        });
        const res5 = await fetch(vtScanUrl, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: 'Bearer token-active-1',
          },
          body: JSON.stringify({ url: 'https://vt-4.example/' }),
        });
        const body5 = (await res5.json()) as {
          data: {
            verdict: string;
            providerStatus: Array<{ queryStatus: string }>;
          };
        };
        expect(res5.status).toBe(201);
        expect(body5.data.verdict).toBe('INCONCLUSIVE');
        expect(body5.data.providerStatus[0]?.queryStatus).toBe('RATE_LIMITED');
        expect(vtFetch).toHaveBeenCalledTimes(3);
      } finally {
        await new Promise<void>((resolve, reject) => {
          vtServer.close((err) => (err ? reject(err) : resolve()));
        });
      }
    });

    it('fails startup when VIRUSTOTAL_ENABLED=true without VIRUSTOTAL_API_KEY', () => {
      const invalidVtEnv = {
        ...parseEnv({
          MONGODB_URI: 'mongodb://localhost:27017/cybershield_test',
          NODE_ENV: 'test',
        }),
        VIRUSTOTAL_ENABLED: true,
        VIRUSTOTAL_API_KEY: '',
      };

      expect(() =>
        createApp(invalidVtEnv, {
          verifyTokenFn,
          userModel,
          scanRepository: scanRepo,
        }),
      ).toThrow(/VIRUSTOTAL_API_KEY is required/);
    });

    it('returns sanitized 500 SRV_001 when single or bulk deletion fails in database', async () => {
      scanRepo.setFailNextDelete(true);
      const singleErrRes = await fetch(`${baseUrl}/api/v1/scans/${SCAN_1}`, {
        method: 'DELETE',
        headers: { Authorization: 'Bearer token-active-1' },
      });
      const singleText = await singleErrRes.text();
      expect(singleErrRes.status).toBe(500);
      expect((JSON.parse(singleText) as { error: { code: string } }).error.code).toBe('SRV_001');
      expect(singleText).not.toContain('mongodb+srv');

      scanRepo.setFailNextDelete(true);
      const bulkErrRes = await fetch(`${baseUrl}/api/v1/scans`, {
        method: 'DELETE',
        headers: { Authorization: 'Bearer token-active-1' },
      });
      const bulkText = await bulkErrRes.text();
      expect(bulkErrRes.status).toBe(500);
      expect((JSON.parse(bulkText) as { error: { code: string } }).error.code).toBe('SRV_001');
      expect(bulkText).not.toContain('mongodb+srv');
    });
  });
});
