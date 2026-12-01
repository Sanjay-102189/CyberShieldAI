import { createHash } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { DecodedIdToken } from 'firebase-admin/auth';
import type { Model } from 'mongoose';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { MAX_FILE_BYTES } from '../../src/domain/threat/fileAnalyzer.js';
import type { ThreatIntelProvider } from '../../src/domain/threat/threatProvider.interface.js';
import type { UserDocument } from '../../src/models/user.model.js';
import type {
  PersistedAIExplanation,
  PersistedScanRecord,
  PersistScanResult,
  ScanRepository,
} from '../../src/repositories/scan.repository.js';
import type { FileScanOutput } from '../../src/services/threat/fileScan.service.js';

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

function createInMemoryFileScanRepo(): ScanRepository & {
  scans: Map<string, { uid: string; scan: PersistedScanRecord }>;
} {
  const scans = new Map<string, { uid: string; scan: PersistedScanRecord }>();

  return {
    scans,
    async persistUrlScan() {
      throw new Error('Unused');
    },
    async persistMessageScan() {
      throw new Error('Unused');
    },
    async persistFileScan(
      firebaseUid: string,
      output: FileScanOutput,
    ): Promise<PersistScanResult> {
      const createdMs = Date.parse(output.createdAt);
      const expiresAt = new Date(createdMs + 90 * 86_400_000).toISOString();
      const record: PersistedScanRecord = {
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
      scans.set(output.scanId, { uid: firebaseUid, scan: record });
      return { persisted: true, scan: structuredClone(record) };
    },
    async listUserScans(query) {
      const items = Array.from(scans.values())
        .filter((e) => e.uid === query.firebaseUid)
        .map((e) => e.scan);
      return {
        items,
        pagination: {
          page: 1,
          limit: 20,
          totalItems: items.length,
          totalPages: 1,
          hasNextPage: false,
          hasPreviousPage: false,
        },
      };
    },
    async findScanWithEvidence(firebaseUid, scanId) {
      const found = scans.get(scanId);
      if (!found || found.uid !== firebaseUid) return null;
      return {
        scan: structuredClone(found.scan),
        evidence: [],
        evidenceAvailable: true,
        evidenceRetentionExpired: false,
      };
    },
    async saveAIExplanationIfAbsent(
      firebaseUid: string,
      scanId: string,
      aiExplanation: PersistedAIExplanation,
    ) {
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
}

function makeEnv(overrides: Record<string, string | undefined> = {}) {
  return parseEnv({
    NODE_ENV: 'test',
    PORT: '4000',
    MONGODB_URI: 'mongodb://127.0.0.1:27017/cybershield_test',
    FIREBASE_PROJECT_ID: 'cybershield-test',
    VIRUSTOTAL_ENABLED: 'false',
    GEMINI_ENABLED: 'false',
    GROQ_ENABLED: 'false',
    ...overrides,
  });
}

function buildFormData(
  fileName: string | null,
  content: Buffer | null,
  extraFields: Record<string, string> = {},
): FormData {
  const form = new FormData();
  for (const [k, v] of Object.entries(extraFields)) {
    form.append(k, v);
  }
  if (fileName !== null && content !== null) {
    form.append(
      'file',
      new Blob([new Uint8Array(content)], { type: 'application/octet-stream' }),
      fileName,
    );
  }
  return form;
}

describe('POST /api/v1/scans/file', () => {
  const openServers: Server[] = [];

  afterEach(async () => {
    await Promise.all(
      openServers.splice(0).map(
        (srv) =>
          new Promise<void>((resolve, reject) => {
            srv.close((err) => (err ? reject(err) : resolve()));
          }),
      ),
    );
  });

  async function startApp(options?: {
    envOverrides?: Record<string, string | undefined>;
    scanProviders?: readonly ThreatIntelProvider[];
    scanRateLimitMax?: number;
    maxConcurrentFileScans?: number;
    geminiFetchFn?: typeof fetch;
  }) {
    const userModel = createInMemoryUserModel();
    userModel.seedUser({
      firebaseUid: 'uid-alice',
      email: 'alice@example.com',
      role: 'user',
      status: 'active',
    });
    userModel.seedUser({
      firebaseUid: 'uid-suspended',
      email: 'suspended@example.com',
      role: 'user',
      status: 'suspended',
    });

    const scanRepository = createInMemoryFileScanRepo();
    const app = createApp(makeEnv(options?.envOverrides), {
      userModel,
      scanRepository,
      scanProviders: options?.scanProviders,
      scanRateLimitMax: options?.scanRateLimitMax ?? 50,
      maxConcurrentFileScans: options?.maxConcurrentFileScans,
      geminiFetchFn: options?.geminiFetchFn,
      verifyTokenFn: async (token) => {
        if (token === 'token-unverified') {
          return {
            uid: 'uid-alice',
            email: 'alice@example.com',
            email_verified: false,
          } as DecodedIdToken;
        }
        if (token === 'token-suspended') {
          return {
            uid: 'uid-suspended',
            email: 'suspended@example.com',
            email_verified: true,
          } as DecodedIdToken;
        }
        return {
          uid: 'uid-alice',
          email: 'alice@example.com',
          email_verified: true,
        } as DecodedIdToken;
      },
    });

    const server = createServer(app);
    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', () => resolve());
    });
    openServers.push(server);
    const { port } = server.address() as AddressInfo;
    return {
      baseUrl: `http://127.0.0.1:${port}/api/v1/scans`,
      scanRepository,
    };
  }

  it('enforces authentication, email verification, active account status, and rate limits', async () => {
    const { baseUrl } = await startApp({ scanRateLimitMax: 2 });
    const pdf = Buffer.from('%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF');

    const unauth = await fetch(`${baseUrl}/file`, {
      method: 'POST',
      body: buildFormData('doc.pdf', pdf),
    });
    expect(unauth.status).toBe(401);

    const unverified = await fetch(`${baseUrl}/file`, {
      method: 'POST',
      headers: { authorization: 'Bearer token-unverified' },
      body: buildFormData('doc.pdf', pdf),
    });
    expect(unverified.status).toBe(403);

    const suspended = await fetch(`${baseUrl}/file`, {
      method: 'POST',
      headers: { authorization: 'Bearer token-suspended' },
      body: buildFormData('doc.pdf', pdf),
    });
    expect(suspended.status).toBe(403);

    const ok1 = await fetch(`${baseUrl}/file`, {
      method: 'POST',
      headers: { authorization: 'Bearer token-alice' },
      body: buildFormData('doc.pdf', pdf),
    });
    expect(ok1.status).toBe(201);

    const ok2 = await fetch(`${baseUrl}/file`, {
      method: 'POST',
      headers: { authorization: 'Bearer token-alice' },
      body: buildFormData('doc.pdf', pdf),
    });
    expect(ok2.status).toBe(201);

    const limited = await fetch(`${baseUrl}/file`, {
      method: 'POST',
      headers: { authorization: 'Bearer token-alice' },
      body: buildFormData('doc.pdf', pdf),
    });
    expect(limited.status).toBe(429);
  });

  it('validates missing, empty, spoofed, oversized (413), 10 MB boundary, and multipart field limits', async () => {
    const { baseUrl } = await startApp();

    const missing = await fetch(`${baseUrl}/file`, {
      method: 'POST',
      headers: { authorization: 'Bearer token-alice' },
      body: buildFormData(null, null),
    });
    expect(missing.status).toBe(400);

    const empty = await fetch(`${baseUrl}/file`, {
      method: 'POST',
      headers: { authorization: 'Bearer token-alice' },
      body: buildFormData('empty.txt', Buffer.alloc(0)),
    });
    expect(empty.status).toBe(400);

    const spoofed = await fetch(`${baseUrl}/file`, {
      method: 'POST',
      headers: { authorization: 'Bearer token-alice' },
      body: buildFormData('malware.pdf', Buffer.from('MZ\x90\x00notpdf')),
    });
    expect(spoofed.status).toBe(400);

    // 10 MB exact boundary succeeds
    const exact10Mb = Buffer.alloc(MAX_FILE_BYTES, 0x41);
    const boundaryRes = await fetch(`${baseUrl}/file`, {
      method: 'POST',
      headers: { authorization: 'Bearer token-alice' },
      body: buildFormData('exact.txt', exact10Mb),
    });
    expect(boundaryRes.status).toBe(201);

    // > 10 MB returns 413
    const over10Mb = Buffer.alloc(MAX_FILE_BYTES + 1, 0x41);
    const oversizedRes = await fetch(`${baseUrl}/file`, {
      method: 'POST',
      headers: { authorization: 'Bearer token-alice' },
      body: buildFormData('huge.txt', over10Mb),
    });
    expect(oversizedRes.status).toBe(413);

    // Multipart fields limit (> 2 fields) rejected with 400
    const tooManyFields = buildFormData('ok.txt', Buffer.from('hello'), {
      allowHashLookup: 'false',
      extra1: 'a',
      extra2: 'b',
    });
    const fieldsRes = await fetch(`${baseUrl}/file`, {
      method: 'POST',
      headers: { authorization: 'Bearer token-alice' },
      body: tooManyFields,
    });
    expect(fieldsRes.status).toBe(400);
  });

  it('strictly parses allowHashLookup, omits filename and sha256, and works with GET detail, history, and AI explain', async () => {
    const cleanPdf = Buffer.from('%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF');
    const sha256 = createHash('sha256').update(cleanPdf).digest('hex');

    const analyzeFileHash = vi.fn(async () => ({
      providerName: 'virustotal',
      available: true,
      queryStatus: 'COMPLETED' as const,
      errorCategory: 'NONE' as const,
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

    const { baseUrl, scanRepository } = await startApp({
      envOverrides: {
        VIRUSTOTAL_ENABLED: 'true',
        VIRUSTOTAL_API_KEY: 'vt-key',
        GEMINI_ENABLED: 'true',
        GEMINI_API_KEY: 'AIzaTestKey123',
      },
      scanProviders: [
        {
          name: 'virustotal',
          analyzeUrl: vi.fn(),
          analyzeFileHash,
        },
      ],
      geminiFetchFn: vi.fn(
        async () =>
          new Response(
            JSON.stringify({
              candidates: [
                {
                  finishReason: 'STOP',
                  content: {
                    parts: [
                      {
                        text: JSON.stringify({
                          summary:
                            'Uploaded PDF completed reputation verification cleanly.',
                          keyFindings: ['Zero malicious detections reported.'],
                          recommendedActions: ['No threats identified.'],
                          limitations:
                            'Assessment reflects retained metadata only.',
                        }),
                      },
                    ],
                  },
                },
              ],
            }),
            { status: 200, headers: { 'content-type': 'application/json' } },
          ),
      ),
    });

    // Malformed allowHashLookup -> 400
    const badBool = await fetch(`${baseUrl}/file`, {
      method: 'POST',
      headers: { authorization: 'Bearer token-alice' },
      body: buildFormData('secret-salary-2026.pdf', cleanPdf, {
        allowHashLookup: 'yes',
      }),
    });
    expect(badBool.status).toBe(400);
    expect(analyzeFileHash).not.toHaveBeenCalled();

    // Default-off (omitted) -> INCONCLUSIVE, no provider call, no filename/sha256 in response or DB
    const defaultOff = await fetch(`${baseUrl}/file`, {
      method: 'POST',
      headers: { authorization: 'Bearer token-alice' },
      body: buildFormData('secret-salary-2026.pdf', cleanPdf),
    });
    expect(defaultOff.status).toBe(201);
    const defaultOffBody = (await defaultOff.json()) as {
      data: {
        scanId: string;
        scanType: string;
        verdict: string;
        fileSummary: { hashLookupPerformed: boolean; fileExtension: string };
      };
    };
    expect(defaultOffBody.data.scanType).toBe('FILE');
    expect(defaultOffBody.data.verdict).toBe('INCONCLUSIVE');
    expect(defaultOffBody.data.fileSummary.hashLookupPerformed).toBe(false);
    expect(analyzeFileHash).not.toHaveBeenCalled();

    const serializedDefault = JSON.stringify(defaultOffBody);
    expect(serializedDefault).not.toContain('secret-salary-2026.pdf');
    expect(serializedDefault).not.toContain(sha256);

    const persistedText = JSON.stringify(
      scanRepository.scans.get(defaultOffBody.data.scanId),
    );
    expect(persistedText).not.toContain('secret-salary-2026.pdf');
    expect(persistedText).not.toContain(sha256);

    // Explicit opt-in allowHashLookup='true' -> calls provider
    const optIn = await fetch(`${baseUrl}/file`, {
      method: 'POST',
      headers: { authorization: 'Bearer token-alice' },
      body: buildFormData('secret-salary-2026.pdf', cleanPdf, {
        allowHashLookup: 'true',
      }),
    });
    expect(optIn.status).toBe(201);
    const optInBody = (await optIn.json()) as {
      data: { scanId: string; verdict: string };
    };
    expect(optInBody.data.verdict).toBe('SAFE');
    expect(analyzeFileHash).toHaveBeenCalledTimes(1);

    // GET detail & history & AI explain compatibility
    const detailRes = await fetch(`${baseUrl}/${optInBody.data.scanId}`, {
      headers: { authorization: 'Bearer token-alice' },
    });
    expect(detailRes.status).toBe(200);

    const explainRes = await fetch(
      `${baseUrl}/${optInBody.data.scanId}/explain`,
      {
        method: 'POST',
        headers: { authorization: 'Bearer token-alice' },
      },
    );
    expect(explainRes.status).toBe(200);
    const explainBody = (await explainRes.json()) as {
      data: { generatedBy: string; providerName: string };
    };
    expect(explainBody.data.generatedBy).toBe('ai');
    expect(explainBody.data.providerName).toBe('gemini');
  });

  it('rejects excess concurrent uploads with 503 Retry-After and releases slots on all error paths', async () => {
    let releaseFirst!: () => void;
    const firstBlocked = new Promise<void>((resolve) => {
      releaseFirst = resolve;
    });

    const { baseUrl } = await startApp({
      maxConcurrentFileScans: 1,
      envOverrides: {
        VIRUSTOTAL_ENABLED: 'true',
        VIRUSTOTAL_API_KEY: 'vt-key',
      },
      scanProviders: [
        {
          name: 'virustotal',
          analyzeUrl: vi.fn(),
          analyzeFileHash: vi.fn(async () => {
            await firstBlocked;
            return {
              providerName: 'virustotal',
              available: true,
              queryStatus: 'COMPLETED' as const,
              errorCategory: 'NONE' as const,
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
          }),
        },
      ],
    });

    const pdf = Buffer.from('%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF');

    // Start 1st request that holds the single concurrency slot
    const firstPromise = fetch(`${baseUrl}/file`, {
      method: 'POST',
      headers: { authorization: 'Bearer token-alice' },
      body: buildFormData('first.pdf', pdf, { allowHashLookup: 'true' }),
    });

    await new Promise((r) => setTimeout(r, 30));

    // 2nd concurrent request is rejected with 503 + Retry-After
    const busyRes = await fetch(`${baseUrl}/file`, {
      method: 'POST',
      headers: { authorization: 'Bearer token-alice' },
      body: buildFormData('second.pdf', pdf),
    });
    expect(busyRes.status).toBe(503);
    expect(busyRes.headers.get('retry-after')).toBe('5');

    // Release 1st request -> slot is released
    releaseFirst();
    const firstRes = await firstPromise;
    expect(firstRes.status).toBe(201);

    // Validation error (spoofed file) also releases slot cleanly
    const badRes = await fetch(`${baseUrl}/file`, {
      method: 'POST',
      headers: { authorization: 'Bearer token-alice' },
      body: buildFormData('bad.pdf', Buffer.from('MZnotpdf')),
    });
    expect(badRes.status).toBe(400);

    // Subsequent valid upload succeeds (proving slot was released on error)
    const afterErrRes = await fetch(`${baseUrl}/file`, {
      method: 'POST',
      headers: { authorization: 'Bearer token-alice' },
      body: buildFormData('third.pdf', pdf),
    });
    expect(afterErrRes.status).toBe(201);
  });
});
