import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { DecodedIdToken } from 'firebase-admin/auth';
import type { Model } from 'mongoose';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createApp, type CreateAppOptions } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import type { ThreatIntelProvider } from '../../src/domain/threat/threatProvider.interface.js';
import type { UserDocument } from '../../src/models/user.model.js';
import {
  ScanPersistenceError,
  type PersistedEvidenceRecord,
  type PersistedScanRecord,
} from '../../src/repositories/scan.repository.js';
import { MockThreatIntelProvider } from '../../src/services/threat/mockThreatProvider.js';
import type { ScanApplicationRepository } from '../../src/services/threat/scanApplication.service.js';

interface StoredUser extends UserDocument {
  _id: string;
}

function createInMemoryUserModel() {
  const store = new Map<string, StoredUser>();

  return {
    seedUser(
      user: Partial<StoredUser> & { firebaseUid: string; email: string },
    ) {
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
  };
}

function createInMemoryScanRepo() {
  const scans = new Map<string, { uid: string; scan: PersistedScanRecord }>();
  const evidences = new Map<
    string,
    { uid: string; items: PersistedEvidenceRecord[] }
  >();
  let failNextMessagePersistence = false;

  const repo: ScanApplicationRepository & {
    scans: typeof scans;
    evidences: typeof evidences;
    setFailNextMessagePersistence: (fail: boolean) => void;
  } = {
    scans,
    evidences,
    setFailNextMessagePersistence(fail: boolean) {
      failNextMessagePersistence = fail;
    },
    async persistUrlScan(firebaseUid, output) {
      const expiresAt = new Date(
        new Date(output.createdAt).getTime() + 90 * 86_400_000,
      ).toISOString();
      const record: PersistedScanRecord = {
        scanId: output.scanId,
        scanType: output.scanType,
        verdict: output.verdict,
        assessmentLevel: output.assessmentLevel,
        target: output.target,
        evidenceCount: output.evidenceSummary.length,
        createdAt: output.createdAt,
        expiresAt,
        providerStatus: output.providerStatus,
        appliedRules: output.appliedRules,
        explanation: output.explanation,
      };
      scans.set(output.scanId, { uid: firebaseUid, scan: record });
      evidences.set(output.scanId, {
        uid: firebaseUid,
        items: output.evidenceSummary.map((ev) => ({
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
          expiresAt: new Date(
            new Date(ev.timestamp).getTime() + 30 * 86_400_000,
          ).toISOString(),
        })),
      });
      return { persisted: true, scan: record };
    },
    async persistMessageScan(firebaseUid, output) {
      if (failNextMessagePersistence) {
        failNextMessagePersistence = false;
        throw new ScanPersistenceError('PERSISTENCE_FAILED', 'Simulated DB outage');
      }
      const expiresAt = new Date(
        new Date(output.createdAt).getTime() + 90 * 86_400_000,
      ).toISOString();
      const record: PersistedScanRecord = {
        scanId: output.scanId,
        scanType: output.scanType,
        verdict: output.verdict,
        assessmentLevel: output.assessmentLevel,
        messageSummary: output.messageSummary,
        evidenceCount: output.evidenceSummary.length,
        createdAt: output.createdAt,
        expiresAt,
        providerStatus: output.providerStatus,
        appliedRules: output.appliedRules,
        explanation: output.explanation,
      };
      scans.set(output.scanId, { uid: firebaseUid, scan: record });
      evidences.set(output.scanId, {
        uid: firebaseUid,
        items: output.evidenceSummary.map((ev) => ({
          source: ev.source,
          origin: ev.origin ?? 'LOCAL',
          indicatorType: ev.indicatorType,
          severity: ev.severity,
          confidence: ev.confidence,
          reliability: ev.reliability,
          timestamp: ev.timestamp,
          explanation: ev.explanation,
          expiresAt: new Date(
            new Date(ev.timestamp).getTime() + 30 * 86_400_000,
          ).toISOString(),
        })),
      });
      return { persisted: true, scan: record };
    },
    async listUserScans(query) {
      const userScans = Array.from(scans.values())
        .filter((entry) => entry.uid === query.firebaseUid)
        .filter(
          (entry) =>
            !query.scanType || entry.scan.scanType === query.scanType,
        )
        .map((entry) => entry.scan);
      return {
        items: userScans,
        pagination: {
          page: 1,
          limit: 20,
          totalItems: userScans.length,
          totalPages: 1,
          hasNextPage: false,
          hasPreviousPage: false,
        },
      };
    },
    async persistFileScan() {
      throw new Error('Not used in messageScan.api.test.ts');
    },
    async findScanWithEvidence(firebaseUid, scanId) {
      const found = scans.get(scanId);
      if (!found || found.uid !== firebaseUid) return null;
      const ev = evidences.get(scanId)?.items ?? [];
      return {
        scan: found.scan,
        evidence: ev,
        evidenceAvailable: found.scan.evidenceCount === 0 || ev.length > 0,
        evidenceRetentionExpired: found.scan.evidenceCount > 0 && ev.length === 0,
      };
    },
    async saveAIExplanationIfAbsent(firebaseUid, scanId, aiExplanation) {
      const found = scans.get(scanId);
      if (!found || found.uid !== firebaseUid) return null;
      if (!found.scan.aiExplanation) {
        found.scan.aiExplanation = structuredClone(aiExplanation);
      }
      return structuredClone(found.scan.aiExplanation);
    },
    async deleteUserScan() {
      return { scanId: '', deleted: false };
    },
    async deleteAllUserScans() {
      return { deletedScansCount: 0, deletedEvidenceCount: 0 };
    },
  };

  return repo;
}

function makeEnv(overrides: Record<string, string | undefined> = {}) {
  return parseEnv({
    NODE_ENV: 'test',
    PORT: '4000',
    MONGODB_URI: 'mongodb://127.0.0.1:27017/cybershield_test',
    FIREBASE_PROJECT_ID: 'cybershield-test',
    GEMINI_ENABLED: 'false',
    GROQ_ENABLED: 'false',
    ...overrides,
  });
}

describe('POST /api/v1/scans/message', () => {
  const openServers: Server[] = [];

  afterEach(async () => {
    await Promise.all(
      openServers.splice(0).map(
        (srv) =>
          new Promise<void>((resolve) => {
            srv.close(() => resolve());
          }),
      ),
    );
  });

  async function startTestApp(
    envOverrides: Record<string, string | undefined> = {},
    appOptions: Partial<CreateAppOptions> = {},
  ) {
    const userModel = createInMemoryUserModel();
    userModel.seedUser({ firebaseUid: 'uid-alice', email: 'alice@example.com' });
    userModel.seedUser({ firebaseUid: 'uid-bob', email: 'bob@example.com' });
    userModel.seedUser({
      firebaseUid: 'uid-disabled',
      email: 'disabled@example.com',
      status: 'disabled',
    });

    const verifyTokenFn = vi.fn(async (token: string): Promise<DecodedIdToken> => {
      if (token === 'token-alice') {
        return {
          uid: 'uid-alice',
          email: 'alice@example.com',
          email_verified: true,
        } as DecodedIdToken;
      }
      if (token === 'token-bob') {
        return {
          uid: 'uid-bob',
          email: 'bob@example.com',
          email_verified: true,
        } as DecodedIdToken;
      }
      if (token === 'token-unverified') {
        return {
          uid: 'uid-alice',
          email: 'alice@example.com',
          email_verified: false,
        } as DecodedIdToken;
      }
      if (token === 'token-disabled') {
        return {
          uid: 'uid-disabled',
          email: 'disabled@example.com',
          email_verified: true,
        } as DecodedIdToken;
      }
      throw new Error('Invalid token');
    });

    const scanRepository = createInMemoryScanRepo();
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

    const app = createApp(makeEnv(envOverrides), {
      userModel,
      verifyTokenFn,
      scanProviders: [cleanProvider],
      scanRepository,
      ...appOptions,
    });

    const server = createServer(app);
    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', () => resolve());
    });
    openServers.push(server);

    const address = server.address() as AddressInfo;
    return {
      baseUrl: `http://127.0.0.1:${address.port}`,
      scanRepository,
    };
  }

  it('enforces auth, verified email, active account, and strict Zod body validation (VAL_001)', async () => {
    const { baseUrl } = await startTestApp();

    const noAuth = await fetch(`${baseUrl}/api/v1/scans/message`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ message: 'Hello' }),
    });
    expect(noAuth.status).toBe(401);

    const unverified = await fetch(`${baseUrl}/api/v1/scans/message`, {
      method: 'POST',
      headers: {
        authorization: 'Bearer token-unverified',
        'content-type': 'application/json',
      },
      body: JSON.stringify({ message: 'Hello' }),
    });
    expect(unverified.status).toBe(403);

    const inactive = await fetch(`${baseUrl}/api/v1/scans/message`, {
      method: 'POST',
      headers: {
        authorization: 'Bearer token-disabled',
        'content-type': 'application/json',
      },
      body: JSON.stringify({ message: 'Hello' }),
    });
    expect(inactive.status).toBe(403);

    for (const badBody of [
      {},
      { message: '   ' },
      { message: 'a'.repeat(10_001) },
      { message: 'Hello', extraField: 'nope' },
      { message: 'Hello', channel: 'telegram' },
    ]) {
      const badRes = await fetch(`${baseUrl}/api/v1/scans/message`, {
        method: 'POST',
        headers: {
          authorization: 'Bearer token-alice',
          'content-type': 'application/json',
        },
        body: JSON.stringify(badBody),
      });
      expect(badRes.status).toBe(400);
      const body = (await badRes.json()) as { error: { code: string } };
      expect(body.error.code).toBe('VAL_001');
    }
  });

  it('shares a single 5 req / 60s per-UID rate limit across POST /url and POST /message with UID isolation', async () => {
    const { baseUrl } = await startTestApp();

    // 3 URL scans + 2 message scans = 5 total for Alice
    for (let i = 0; i < 3; i += 1) {
      const urlRes = await fetch(`${baseUrl}/api/v1/scans/url`, {
        method: 'POST',
        headers: {
          authorization: 'Bearer token-alice',
          'content-type': 'application/json',
        },
        body: JSON.stringify({ url: 'https://example.com' }),
      });
      expect(urlRes.status).toBe(201);
    }

    for (let i = 0; i < 2; i += 1) {
      const msgRes = await fetch(`${baseUrl}/api/v1/scans/message`, {
        method: 'POST',
        headers: {
          authorization: 'Bearer token-alice',
          'content-type': 'application/json',
        },
        body: JSON.stringify({ message: 'Hello there' }),
      });
      expect(msgRes.status).toBe(201);
    }

    // 6th request to /message hits shared RATE_001
    const sixth = await fetch(`${baseUrl}/api/v1/scans/message`, {
      method: 'POST',
      headers: {
        authorization: 'Bearer token-alice',
        'content-type': 'application/json',
      },
      body: JSON.stringify({ message: 'Blocked by shared quota' }),
    });
    expect(sixth.status).toBe(429);
    const sixthBody = (await sixth.json()) as { error: { code: string } };
    expect(sixthBody.error.code).toBe('RATE_001');

    // Bob has independent quota
    const bobRes = await fetch(`${baseUrl}/api/v1/scans/message`, {
      method: 'POST',
      headers: {
        authorization: 'Bearer token-bob',
        'content-type': 'application/json',
      },
      body: JSON.stringify({ message: 'Bob message' }),
    });
    expect(bobRes.status).toBe(201);
  });

  it('persists sanitized MESSAGE scan (201), handles DB failure (200), and integrates with history/detail/explain', async () => {
    const { baseUrl, scanRepository } = await startTestApp();

    const sensitiveMessage =
      'Bank alert for alice@example.com! Your account will be suspended within 24 hours unless you share OTP 887766 at https://phish.example.test/login?token=secret999';

    const res = await fetch(`${baseUrl}/api/v1/scans/message`, {
      method: 'POST',
      headers: {
        authorization: 'Bearer token-alice',
        'content-type': 'application/json',
      },
      body: JSON.stringify({ message: sensitiveMessage, channel: 'sms' }),
    });

    expect(res.status).toBe(201);
    const rawText = await res.text();
    expect(rawText).not.toContain('887766');
    expect(rawText).not.toContain('secret999');
    expect(rawText).not.toContain('phish.example.test');
    expect(rawText).not.toContain('alice@example.com');

    const body = JSON.parse(rawText) as {
      success: boolean;
      data: {
        scanId: string;
        scanType: string;
        verdict: string;
        persisted: boolean;
        messageSummary: {
          channel: string;
          scannedUrlCount: number;
          detectedCategories: string[];
        };
      };
    };
    expect(body.success).toBe(true);
    expect(body.data.scanType).toBe('MESSAGE');
    expect(body.data.verdict).toBe('MALICIOUS');
    expect(body.data.persisted).toBe(true);
    expect(body.data.messageSummary.channel).toBe('sms');
    expect(body.data.messageSummary.scannedUrlCount).toBe(1);

    // Stored DB record never contains raw message/OTP/URL
    const storedSerialized = JSON.stringify(
      scanRepository.scans.get(body.data.scanId),
    );
    expect(storedSerialized).not.toContain('887766');
    expect(storedSerialized).not.toContain('phish.example.test');
    expect(storedSerialized).not.toContain('secret999');

    // GET history & detail compatibility
    const historyRes = await fetch(
      `${baseUrl}/api/v1/scans?scanType=MESSAGE`,
      { headers: { authorization: 'Bearer token-alice' } },
    );
    expect(historyRes.status).toBe(200);
    const historyBody = (await historyRes.json()) as {
      data: { items: Array<{ scanId: string; scanType: string }> };
    };
    expect(historyBody.data.items).toHaveLength(1);
    expect(historyBody.data.items[0]?.scanId).toBe(body.data.scanId);

    const detailRes = await fetch(
      `${baseUrl}/api/v1/scans/${body.data.scanId}`,
      { headers: { authorization: 'Bearer token-alice' } },
    );
    expect(detailRes.status).toBe(200);

    // POST /:scanId/explain compatibility
    const explainRes = await fetch(
      `${baseUrl}/api/v1/scans/${body.data.scanId}/explain`,
      {
        method: 'POST',
        headers: { authorization: 'Bearer token-alice' },
      },
    );
    expect(explainRes.status).toBe(200);
    const explainBody = (await explainRes.json()) as {
      data: { verdict: string; riskLevel: string; generatedBy: string };
    };
    expect(explainBody.data.verdict).toBe('MALICIOUS');
    expect(explainBody.data.riskLevel).toBe('HIGH');
    expect(explainBody.data.generatedBy).toBe('fallback');

    // Persistence failure returns 200 with persistenceWarning
    scanRepository.setFailNextMessagePersistence(true);
    const warnRes = await fetch(`${baseUrl}/api/v1/scans/message`, {
      method: 'POST',
      headers: {
        authorization: 'Bearer token-alice',
        'content-type': 'application/json',
      },
      body: JSON.stringify({ message: 'Hello without URL' }),
    });
    expect(warnRes.status).toBe(200);
    const warnBody = (await warnRes.json()) as {
      data: { persisted: boolean; persistenceWarning: string; verdict: string };
    };
    expect(warnBody.data.persisted).toBe(false);
    expect(warnBody.data.verdict).toBe('INCONCLUSIVE');
    expect(warnBody.data.persistenceWarning).toBeTruthy();
  });

  it('aborts on client disconnect during message scan without persisting', async () => {
    let scanStartedResolve!: () => void;
    const scanStarted = new Promise<void>((r) => {
      scanStartedResolve = r;
    });

    const slowProvider: ThreatIntelProvider = {
      name: 'virustotal',
      analyzeUrl: (_input, signal) =>
        new Promise((_resolve, reject) => {
          scanStartedResolve();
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

    const { baseUrl, scanRepository } = await startTestApp(
      {},
      { scanProviders: [slowProvider] },
    );

    const clientAbort = new AbortController();
    const pending = fetch(`${baseUrl}/api/v1/scans/message`, {
      method: 'POST',
      headers: {
        authorization: 'Bearer token-alice',
        'content-type': 'application/json',
      },
      body: JSON.stringify({ message: 'Check https://slow.example.com' }),
      signal: clientAbort.signal,
    }).catch((err: unknown) => err);

    await scanStarted;
    clientAbort.abort();
    await pending;
    await new Promise((r) => setTimeout(r, 30));

    expect(scanRepository.scans.size).toBe(0);
  });

  it('preserves production dependency-injection and rate-limit restrictions', () => {
    const prodEnv = parseEnv({
      NODE_ENV: 'production',
      PORT: '4000',
      MONGODB_URI: 'mongodb://127.0.0.1:27017/cybershield_prod',
      FIREBASE_PROJECT_ID: 'cybershield-prod',
    });

    expect(() =>
      createApp(prodEnv, {
        scanProviders: [new MockThreatIntelProvider()],
      }),
    ).toThrow(/MockThreatIntelProvider/);

    const realProvider = new MockThreatIntelProvider();
    expect(() =>
      createApp(prodEnv, {
        scanProviders: [
          {
            name: 'prod-intel',
            analyzeUrl: realProvider.analyzeUrl.bind(realProvider),
          },
        ],
        scanRateLimitMax: 20,
      }),
    ).toThrow(/fixed scan rate limits/i);
  });
});
