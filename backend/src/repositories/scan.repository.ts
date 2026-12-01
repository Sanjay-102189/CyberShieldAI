import type { ClientSession, Model } from 'mongoose';
import type {
  AIProviderStructuredOutput,
  AIRiskLevel,
} from '../domain/ai/aiExplanation.types.js';
import type {
  AssessmentLevel,
  EvidenceConfidence,
  EvidenceOrigin,
  EvidenceReliability,
  EvidenceSeverity,
  ProviderStatusSummary,
  ScanType,
  ThreatVerdict,
} from '../domain/threat/threat.types.js';
import {
  DetailedEvidenceModel,
  EVIDENCE_RETENTION_DAYS,
  type DetailedEvidenceDocument,
} from '../models/detailedEvidence.model.js';
import {
  SCAN_RETENTION_DAYS,
  ScanModel,
  type ScanDocument,
} from '../models/scan.model.js';
import type {
  SanitizedScanTarget,
  UrlScanOutput,
} from '../services/threat/urlScan.service.js';
import type {
  StaticFileIndicatorCode,
  SupportedFileExtension,
} from '../domain/threat/fileAnalyzer.js';
import type {
  FileScanOutput,
  SanitizedFileSummary,
} from '../services/threat/fileScan.service.js';
import type {
  MessageChannel,
  MessageScanOutput,
  SanitizedMessageSummary,
} from '../services/threat/messageScan.service.js';
import type { ThreatEvidence } from '../domain/threat/threat.types.js';
import type { MessageSignalCategory } from '../domain/threat/messageAnalyzer.js';

export const DEFAULT_SCAN_PAGE_SIZE = 20;
export const MAX_SCAN_PAGE_SIZE = 50;

const MS_PER_DAY = 86_400_000;

export type ScanPersistenceErrorCode =
  | 'INVALID_INPUT'
  | 'DUPLICATE_SCAN_ID'
  | 'PERSISTENCE_FAILED'
  | 'CLEANUP_FAILED';

export class ScanPersistenceError extends Error {
  public readonly code: ScanPersistenceErrorCode;

  constructor(code: ScanPersistenceErrorCode, message: string) {
    super(message);
    this.name = 'ScanPersistenceError';
    this.code = code;
  }
}

export interface PersistedScanSummary {
  scanId: string;
  scanType: ScanType;
  verdict: ThreatVerdict;
  assessmentLevel: AssessmentLevel;
  target?: SanitizedScanTarget;
  messageSummary?: SanitizedMessageSummary;
  fileSummary?: SanitizedFileSummary;
  evidenceCount: number;
  createdAt: string;
  expiresAt: string;
}

export interface PersistedAIExplanation {
  riskLevel: AIRiskLevel;
  generatedBy: 'ai';
  providerName: string;
  generatedAt: string;
  explanation: AIProviderStructuredOutput;
}

export interface PersistedScanRecord extends PersistedScanSummary {
  providerStatus: ProviderStatusSummary[];
  appliedRules: string[];
  explanation: string;
  aiExplanation?: PersistedAIExplanation;
}

export interface PersistedEvidenceRecord {
  source: string;
  origin: EvidenceOrigin;
  indicatorType: string;
  indicatorValue?: string;
  severity: EvidenceSeverity;
  confidence: EvidenceConfidence;
  reliability: EvidenceReliability;
  timestamp: string;
  explanation: string;
  expiresAt: string;
}

export interface PersistScanResult {
  persisted: true;
  scan: PersistedScanRecord;
}

export interface ListScansQuery {
  firebaseUid: string;
  page?: number;
  limit?: number;
  sort?: 'newest' | 'oldest';
  verdict?: ThreatVerdict;
  scanType?: ScanType;
  now?: Date;
}

export interface PaginatedScansResult {
  items: PersistedScanSummary[];
  pagination: {
    page: number;
    limit: number;
    totalItems: number;
    totalPages: number;
    hasNextPage: boolean;
    hasPreviousPage: boolean;
  };
}

export interface GetScanDetailResult {
  scan: PersistedScanRecord;
  evidence: PersistedEvidenceRecord[];
  evidenceAvailable: boolean;
  evidenceRetentionExpired: boolean;
}

export interface DeleteScanResult {
  scanId: string;
  deleted: boolean;
}

export interface DeleteAllScansResult {
  deletedScansCount: number;
  deletedEvidenceCount: number;
}

export interface ScanRepository {
  persistUrlScan(
    firebaseUid: string,
    output: UrlScanOutput,
  ): Promise<PersistScanResult>;
  persistMessageScan(
    firebaseUid: string,
    output: MessageScanOutput,
  ): Promise<PersistScanResult>;
  persistFileScan(
    firebaseUid: string,
    output: FileScanOutput,
  ): Promise<PersistScanResult>;
  listUserScans(query: ListScansQuery): Promise<PaginatedScansResult>;
  findScanWithEvidence(
    firebaseUid: string,
    scanId: string,
    now?: Date,
  ): Promise<GetScanDetailResult | null>;
  saveAIExplanationIfAbsent(
    firebaseUid: string,
    scanId: string,
    aiExplanation: PersistedAIExplanation,
    now?: Date,
  ): Promise<PersistedAIExplanation | null>;
  deleteUserScan(
    firebaseUid: string,
    scanId: string,
    now?: Date,
  ): Promise<DeleteScanResult>;
  deleteAllUserScans(firebaseUid: string): Promise<DeleteAllScansResult>;
}

export type ScanPersistencePort = ScanRepository;

function assertNonEmptyUid(uid: string): string {
  const trimmed = uid.trim();
  if (!trimmed) {
    throw new ScanPersistenceError(
      'INVALID_INPUT',
      'firebaseUid must be a non-empty string',
    );
  }
  return trimmed;
}

function parseValidDate(isoOrDate: string | Date, label: string): Date {
  const date = isoOrDate instanceof Date ? isoOrDate : new Date(isoOrDate);
  if (Number.isNaN(date.getTime())) {
    throw new ScanPersistenceError(
      'INVALID_INPUT',
      `${label} must be a valid timestamp`,
    );
  }
  return date;
}

function isDuplicateKeyError(err: unknown): boolean {
  const candidate = err as { code?: number; message?: string } | null;
  if (candidate?.code === 11000) return true;
  return (
    typeof candidate?.message === 'string' &&
    candidate.message.includes('E11000')
  );
}

function isTransactionUnsupportedError(err: unknown): boolean {
  const candidate = err as {
    message?: string;
    errorLabels?: unknown;
  } | null;

  if (Array.isArray(candidate?.errorLabels)) {
    if (
      candidate.errorLabels.includes('UnknownTransactionCommitResult') ||
      candidate.errorLabels.includes('TransientTransactionError')
    ) {
      return false;
    }
  }

  if (typeof candidate?.message !== 'string') {
    return false;
  }

  const msg = candidate.message.trim().toLowerCase();
  return (
    msg.startsWith(
      'transaction numbers are only allowed on a replica set member or mongos',
    ) || msg === 'transactions are not supported'
  );
}

function toPersistedScanSummary(doc: ScanDocument): PersistedScanSummary {
  return {
    scanId: doc.scanId,
    scanType: doc.scanType,
    verdict: doc.verdict,
    assessmentLevel: doc.assessmentLevel,
    ...(doc.target
      ? {
          target: {
            sanitizedUrl: doc.target.sanitizedUrl,
            hostname: doc.target.hostname,
            originalScheme: doc.target.originalScheme,
            port: doc.target.port ?? '',
            isIpLiteral: doc.target.isIpLiteral,
            redactedQueryParams: [...(doc.target.redactedQueryParams ?? [])],
          },
        }
      : {}),
    ...(doc.messageSummary
      ? {
          messageSummary: {
            channel: doc.messageSummary.channel as MessageChannel,
            characterLength: doc.messageSummary.characterLength,
            extractedUrlCount: doc.messageSummary.extractedUrlCount,
            scannedUrlCount: doc.messageSummary.scannedUrlCount,
            malformedOrBlockedUrlCount:
              doc.messageSummary.malformedOrBlockedUrlCount,
            detectedCategories: [
              ...(doc.messageSummary.detectedCategories ?? []),
            ] as MessageSignalCategory[],
          },
        }
      : {}),
    ...(doc.fileSummary
      ? {
          fileSummary: {
            fileExtension: doc.fileSummary
              .fileExtension as SupportedFileExtension,
            detectedMimeType: doc.fileSummary.detectedMimeType,
            sizeBytes: doc.fileSummary.sizeBytes,
            staticIndicators: [
              ...(doc.fileSummary.staticIndicators ?? []),
            ] as StaticFileIndicatorCode[],
            hashLookupPerformed: doc.fileSummary.hashLookupPerformed,
          },
        }
      : {}),
    evidenceCount: doc.evidenceCount,
    createdAt: new Date(doc.createdAt).toISOString(),
    expiresAt: new Date(doc.expiresAt).toISOString(),
  };
}

function toPersistedAIExplanation(
  aiExplanation: NonNullable<ScanDocument['aiExplanation']>,
): PersistedAIExplanation {
  return {
    riskLevel: aiExplanation.riskLevel,
    generatedBy: 'ai',
    providerName: aiExplanation.providerName,
    generatedAt: new Date(aiExplanation.generatedAt).toISOString(),
    explanation: {
      summary: aiExplanation.explanation.summary,
      keyFindings: [...(aiExplanation.explanation.keyFindings ?? [])],
      recommendedActions: [
        ...(aiExplanation.explanation.recommendedActions ?? []),
      ],
      limitations: aiExplanation.explanation.limitations,
    },
  };
}

function toPersistedScanRecord(doc: ScanDocument): PersistedScanRecord {
  return {
    ...toPersistedScanSummary(doc),
    providerStatus: (doc.providerStatus ?? []).map((status) => ({
      providerName: status.providerName,
      available: status.available,
      queryStatus: status.queryStatus,
      errorCategory: status.errorCategory,
    })),
    appliedRules: [...(doc.appliedRules ?? [])],
    explanation: doc.explanation,
    ...(doc.aiExplanation
      ? { aiExplanation: toPersistedAIExplanation(doc.aiExplanation) }
      : {}),
  };
}

function toPersistedEvidenceRecord(
  doc: DetailedEvidenceDocument,
): PersistedEvidenceRecord {
  return {
    source: doc.source,
    origin: doc.origin,
    indicatorType: doc.indicatorType,
    ...(typeof doc.sanitizedIndicatorValue === 'string'
      ? { indicatorValue: doc.sanitizedIndicatorValue }
      : {}),
    severity: doc.severity,
    confidence: doc.confidence,
    reliability: doc.reliability,
    timestamp: new Date(doc.observedAt).toISOString(),
    explanation: doc.sanitizedExplanation,
    expiresAt: new Date(doc.expiresAt).toISOString(),
  };
}

interface NewScanInput {
  scanId: string;
  firebaseUid: string;
  scanType: ScanType;
  verdict: ThreatVerdict;
  assessmentLevel: AssessmentLevel;
  target?: SanitizedScanTarget;
  messageSummary?: SanitizedMessageSummary;
  fileSummary?: SanitizedFileSummary;
  evidenceCount: number;
  providerStatus: ProviderStatusSummary[];
  appliedRules: string[];
  explanation: string;
  createdAt: Date;
  expiresAt: Date;
}

interface NewDetailedEvidenceInput {
  scanId: string;
  firebaseUid: string;
  source: string;
  origin: EvidenceOrigin;
  indicatorType: string;
  sanitizedIndicatorValue?: string;
  sanitizedExplanation: string;
  severity: EvidenceSeverity;
  confidence: EvidenceConfidence;
  reliability: EvidenceReliability;
  observedAt: Date;
  expiresAt: Date;
}

function toPersistedScanRecordFromInput(doc: NewScanInput): PersistedScanRecord {
  return {
    scanId: doc.scanId,
    scanType: doc.scanType,
    verdict: doc.verdict,
    assessmentLevel: doc.assessmentLevel,
    ...(doc.target
      ? {
          target: {
            ...doc.target,
            redactedQueryParams: [...doc.target.redactedQueryParams],
          },
        }
      : {}),
    ...(doc.messageSummary
      ? {
          messageSummary: {
            ...doc.messageSummary,
            detectedCategories: [...doc.messageSummary.detectedCategories],
          },
        }
      : {}),
    ...(doc.fileSummary
      ? {
          fileSummary: {
            ...doc.fileSummary,
            staticIndicators: [...doc.fileSummary.staticIndicators],
          },
        }
      : {}),
    evidenceCount: doc.evidenceCount,
    createdAt: doc.createdAt.toISOString(),
    expiresAt: doc.expiresAt.toISOString(),
    providerStatus: doc.providerStatus.map((s) => ({ ...s })),
    appliedRules: [...doc.appliedRules],
    explanation: doc.explanation,
  };
}

export class MongooseScanRepository implements ScanRepository {
  private readonly scanModel: Model<ScanDocument>;
  private readonly evidenceModel: Model<DetailedEvidenceDocument>;

  constructor(options?: {
    scanModel?: Model<ScanDocument>;
    evidenceModel?: Model<DetailedEvidenceDocument>;
  }) {
    this.scanModel = options?.scanModel ?? ScanModel;
    this.evidenceModel = options?.evidenceModel ?? DetailedEvidenceModel;
  }

  async persistUrlScan(
    firebaseUid: string,
    output: UrlScanOutput,
  ): Promise<PersistScanResult> {
    const uid = assertNonEmptyUid(firebaseUid);
    const createdAt = parseValidDate(output.createdAt, 'createdAt');
    const scanExpiresAt = new Date(
      createdAt.getTime() + SCAN_RETENTION_DAYS * MS_PER_DAY,
    );

    const scanDoc: NewScanInput = {
      scanId: output.scanId,
      firebaseUid: uid,
      scanType: output.scanType,
      verdict: output.verdict,
      assessmentLevel: output.assessmentLevel,
      target: {
        sanitizedUrl: output.target.sanitizedUrl,
        hostname: output.target.hostname,
        originalScheme: output.target.originalScheme,
        port: output.target.port,
        isIpLiteral: output.target.isIpLiteral,
        redactedQueryParams: [...output.target.redactedQueryParams],
      },
      evidenceCount: output.evidenceSummary.length,
      providerStatus: output.providerStatus.map((status) => ({
        providerName: status.providerName,
        available: status.available,
        queryStatus: status.queryStatus,
        errorCategory: status.errorCategory,
      })),
      appliedRules: [...output.appliedRules],
      explanation: output.explanation,
      createdAt,
      expiresAt: scanExpiresAt,
    };

    const evidenceDocs: NewDetailedEvidenceInput[] = output.evidenceSummary.map(
      (ev) => this.toEvidenceInput(output.scanId, uid, ev, true),
    );

    return this.persistScanAndEvidence(scanDoc, evidenceDocs);
  }

  async persistMessageScan(
    firebaseUid: string,
    output: MessageScanOutput,
  ): Promise<PersistScanResult> {
    const uid = assertNonEmptyUid(firebaseUid);
    const createdAt = parseValidDate(output.createdAt, 'createdAt');
    const scanExpiresAt = new Date(
      createdAt.getTime() + SCAN_RETENTION_DAYS * MS_PER_DAY,
    );

    const scanDoc: NewScanInput = {
      scanId: output.scanId,
      firebaseUid: uid,
      scanType: output.scanType,
      verdict: output.verdict,
      assessmentLevel: output.assessmentLevel,
      messageSummary: {
        ...output.messageSummary,
        detectedCategories: [...output.messageSummary.detectedCategories],
      },
      evidenceCount: output.evidenceSummary.length,
      providerStatus: output.providerStatus.map((status) => ({
        providerName: status.providerName,
        available: status.available,
        queryStatus: status.queryStatus,
        errorCategory: status.errorCategory,
      })),
      appliedRules: [...output.appliedRules],
      explanation: output.explanation,
      createdAt,
      expiresAt: scanExpiresAt,
    };

    const evidenceDocs: NewDetailedEvidenceInput[] = output.evidenceSummary.map(
      (ev) => this.toEvidenceInput(output.scanId, uid, ev, false),
    );

    return this.persistScanAndEvidence(scanDoc, evidenceDocs);
  }

  async persistFileScan(
    firebaseUid: string,
    output: FileScanOutput,
  ): Promise<PersistScanResult> {
    const uid = assertNonEmptyUid(firebaseUid);
    const createdAt = parseValidDate(output.createdAt, 'output.createdAt');
    const scanExpiresAt = new Date(
      createdAt.getTime() + SCAN_RETENTION_DAYS * MS_PER_DAY,
    );

    const scanDoc: NewScanInput = {
      scanId: output.scanId,
      firebaseUid: uid,
      scanType: 'FILE',
      verdict: output.verdict,
      assessmentLevel: output.assessmentLevel,
      fileSummary: {
        fileExtension: output.fileSummary.fileExtension,
        detectedMimeType: output.fileSummary.detectedMimeType,
        sizeBytes: output.fileSummary.sizeBytes,
        staticIndicators: [...output.fileSummary.staticIndicators],
        hashLookupPerformed: output.fileSummary.hashLookupPerformed,
      },
      evidenceCount: output.evidenceSummary.length,
      providerStatus: output.providerStatus.map((status) => ({
        providerName: status.providerName,
        available: status.available,
        queryStatus: status.queryStatus,
        errorCategory: status.errorCategory,
      })),
      appliedRules: [...output.appliedRules],
      explanation: output.explanation,
      createdAt,
      expiresAt: scanExpiresAt,
    };

    const evidenceDocs: NewDetailedEvidenceInput[] = output.evidenceSummary.map(
      (ev) => this.toEvidenceInput(output.scanId, uid, ev, true),
    );

    return this.persistScanAndEvidence(scanDoc, evidenceDocs);
  }

  private toEvidenceInput(
    scanId: string,
    uid: string,
    ev: ThreatEvidence,
    allowIndicatorValue: boolean,
  ): NewDetailedEvidenceInput {
    const observedAt = parseValidDate(ev.timestamp, 'evidence.timestamp');
    const expiresAt = new Date(
      observedAt.getTime() + EVIDENCE_RETENTION_DAYS * MS_PER_DAY,
    );
    return {
      scanId,
      firebaseUid: uid,
      source: ev.source,
      origin: ev.origin ?? 'PROVIDER',
      indicatorType: ev.indicatorType,
      ...(allowIndicatorValue && ev.indicatorValue !== undefined
        ? { sanitizedIndicatorValue: ev.indicatorValue }
        : {}),
      sanitizedExplanation: ev.explanation,
      severity: ev.severity,
      confidence: ev.confidence,
      reliability: ev.reliability,
      observedAt,
      expiresAt,
    };
  }

  private async persistScanAndEvidence(
    scanDoc: NewScanInput,
    evidenceDocs: NewDetailedEvidenceInput[],
  ): Promise<PersistScanResult> {

    const session = await this.tryStartSession();
    if (session) {
      let useFallback = false;
      let firstWriteSucceeded = false;
      try {
        await session.withTransaction(async () => {
          await this.scanModel.create([scanDoc], { session });
          firstWriteSucceeded = true;
          if (evidenceDocs.length > 0) {
            await this.evidenceModel.insertMany(evidenceDocs, { session });
          }
        });
        return {
          persisted: true,
          scan: toPersistedScanRecordFromInput(scanDoc),
        };
      } catch (err) {
        if (!firstWriteSucceeded && isTransactionUnsupportedError(err)) {
          useFallback = true;
        } else if (isDuplicateKeyError(err)) {
          throw new ScanPersistenceError(
            'DUPLICATE_SCAN_ID',
            'A scan with this scanId already exists',
          );
        } else {
          throw new ScanPersistenceError(
            'PERSISTENCE_FAILED',
            'Failed to persist scan atomically',
          );
        }
      } finally {
        await session.endSession();
      }

      if (useFallback) {
        await this.persistWithCompensatingCleanup(scanDoc, evidenceDocs);
        return {
          persisted: true,
          scan: toPersistedScanRecordFromInput(scanDoc),
        };
      }
    }

    await this.persistWithCompensatingCleanup(scanDoc, evidenceDocs);
    return {
      persisted: true,
      scan: toPersistedScanRecordFromInput(scanDoc),
    };
  }

  async listUserScans(query: ListScansQuery): Promise<PaginatedScansResult> {
    const uid = assertNonEmptyUid(query.firebaseUid);
    const page = query.page ?? 1;
    const limit = query.limit ?? DEFAULT_SCAN_PAGE_SIZE;

    if (!Number.isInteger(page) || page < 1) {
      throw new RangeError('page must be a positive integer');
    }
    if (!Number.isInteger(limit) || limit < 1 || limit > MAX_SCAN_PAGE_SIZE) {
      throw new RangeError(
        `limit must be an integer between 1 and ${MAX_SCAN_PAGE_SIZE}`,
      );
    }

    const now = query.now ?? new Date();
    const filter = {
      firebaseUid: uid,
      expiresAt: { $gt: now },
      ...(query.verdict ? { verdict: query.verdict } : {}),
      ...(query.scanType ? { scanType: query.scanType } : {}),
    };

    const sortDir = query.sort === 'oldest' ? 1 : -1;
    const skip = (page - 1) * limit;

    const [docs, totalItems] = await Promise.all([
      this.scanModel
        .find(filter)
        .sort({ createdAt: sortDir, _id: sortDir })
        .skip(skip)
        .limit(limit)
        .lean(),
      this.scanModel.countDocuments(filter),
    ]);

    const totalPages = Math.max(1, Math.ceil(totalItems / limit));

    return {
      items: docs.map((doc) => toPersistedScanSummary(doc)),
      pagination: {
        page,
        limit,
        totalItems,
        totalPages,
        hasNextPage: page * limit < totalItems,
        hasPreviousPage: page > 1,
      },
    };
  }

  async findScanWithEvidence(
    firebaseUid: string,
    scanId: string,
    now: Date = new Date(),
  ): Promise<GetScanDetailResult | null> {
    const uid = assertNonEmptyUid(firebaseUid);

    const scanDoc = await this.scanModel
      .findOne({
        scanId,
        firebaseUid: uid,
        expiresAt: { $gt: now },
      })
      .lean();

    if (!scanDoc) {
      return null;
    }

    if (scanDoc.evidenceCount === 0) {
      return {
        scan: toPersistedScanRecord(scanDoc),
        evidence: [],
        evidenceAvailable: true,
        evidenceRetentionExpired: false,
      };
    }

    const evidenceDocs = await this.evidenceModel
      .find({
        scanId,
        firebaseUid: uid,
        expiresAt: { $gt: now },
      })
      .sort({ observedAt: -1, _id: -1 })
      .lean();

    const evidenceRetentionExpired = evidenceDocs.length === 0;

    return {
      scan: toPersistedScanRecord(scanDoc),
      evidence: evidenceDocs.map((doc) => toPersistedEvidenceRecord(doc)),
      evidenceAvailable: !evidenceRetentionExpired,
      evidenceRetentionExpired,
    };
  }

  async saveAIExplanationIfAbsent(
    firebaseUid: string,
    scanId: string,
    aiExplanation: PersistedAIExplanation,
    now: Date = new Date(),
  ): Promise<PersistedAIExplanation | null> {
    const uid = assertNonEmptyUid(firebaseUid);
    const trimmedScanId = scanId.trim();
    if (!trimmedScanId) {
      throw new ScanPersistenceError(
        'INVALID_INPUT',
        'scanId must be a non-empty string',
      );
    }
    if (aiExplanation.generatedBy !== 'ai') {
      throw new ScanPersistenceError(
        'INVALID_INPUT',
        'Only provider-generated AI explanations can be persisted',
      );
    }
    const providerName = aiExplanation.providerName.trim();
    if (!providerName) {
      throw new ScanPersistenceError(
        'INVALID_INPUT',
        'aiExplanation.providerName must be a non-empty string',
      );
    }
    const generatedAt = parseValidDate(
      aiExplanation.generatedAt,
      'aiExplanation.generatedAt',
    );

    const activeFilter = {
      scanId: trimmedScanId,
      firebaseUid: uid,
      expiresAt: { $gt: now },
    };

    try {
      const updated = await this.scanModel
        .findOneAndUpdate(
          {
            ...activeFilter,
            aiExplanation: { $exists: false },
          },
          {
            $set: {
              aiExplanation: {
                riskLevel: aiExplanation.riskLevel,
                generatedBy: 'ai' as const,
                providerName,
                generatedAt,
                explanation: {
                  summary: aiExplanation.explanation.summary,
                  keyFindings: [...aiExplanation.explanation.keyFindings],
                  recommendedActions: [
                    ...aiExplanation.explanation.recommendedActions,
                  ],
                  limitations: aiExplanation.explanation.limitations,
                },
              },
            },
          },
          { new: true, runValidators: true },
        )
        .lean();

      if (updated?.aiExplanation) {
        return toPersistedAIExplanation(updated.aiExplanation);
      }

      const existing = await this.scanModel.findOne(activeFilter).lean();
      if (existing?.aiExplanation) {
        return toPersistedAIExplanation(existing.aiExplanation);
      }

      return null;
    } catch {
      throw new ScanPersistenceError(
        'PERSISTENCE_FAILED',
        'Failed to persist AI explanation',
      );
    }
  }

  async deleteUserScan(
    firebaseUid: string,
    scanId: string,
    now: Date = new Date(),
  ): Promise<DeleteScanResult> {
    const uid = assertNonEmptyUid(firebaseUid);

    const scanFilter = {
      scanId,
      firebaseUid: uid,
      expiresAt: { $gt: now },
    };
    const evidenceFilter = {
      scanId,
      firebaseUid: uid,
    };

    const session = await this.tryStartSession();
    if (session) {
      let useFallback = false;
      let firstDeleteSucceeded = false;
      try {
        let deletedCount = 0;
        await session.withTransaction(async () => {
          const scanResult = await this.scanModel.deleteOne(scanFilter, {
            session,
          });
          firstDeleteSucceeded = true;
          deletedCount = scanResult.deletedCount ?? 0;
          if (deletedCount > 0) {
            await this.evidenceModel.deleteMany(evidenceFilter, { session });
          }
        });
        return { scanId, deleted: deletedCount > 0 };
      } catch (err) {
        if (!firstDeleteSucceeded && isTransactionUnsupportedError(err)) {
          useFallback = true;
        } else {
          throw new ScanPersistenceError(
            'PERSISTENCE_FAILED',
            'Failed to delete scan atomically',
          );
        }
      } finally {
        await session.endSession();
      }

      if (useFallback) {
        const scanResult = await this.scanModel.deleteOne(scanFilter);
        const deleted = (scanResult.deletedCount ?? 0) > 0;
        if (deleted) {
          await this.evidenceModel.deleteMany(evidenceFilter);
        }
        return { scanId, deleted };
      }
    }

    const scanResult = await this.scanModel.deleteOne(scanFilter);
    const deleted = (scanResult.deletedCount ?? 0) > 0;
    if (deleted) {
      await this.evidenceModel.deleteMany(evidenceFilter);
    }
    return { scanId, deleted };
  }

  async deleteAllUserScans(firebaseUid: string): Promise<DeleteAllScansResult> {
    const uid = assertNonEmptyUid(firebaseUid);
    const filter = { firebaseUid: uid };

    const session = await this.tryStartSession();
    if (session) {
      let useFallback = false;
      let anyDeleteSucceeded = false;
      try {
        let deletedScansCount = 0;
        let deletedEvidenceCount = 0;
        await session.withTransaction(async () => {
          const [evRes, scanRes] = await Promise.all([
            this.evidenceModel.deleteMany(filter, { session }).then((res) => {
              anyDeleteSucceeded = true;
              return res;
            }),
            this.scanModel.deleteMany(filter, { session }).then((res) => {
              anyDeleteSucceeded = true;
              return res;
            }),
          ]);
          deletedEvidenceCount = evRes.deletedCount ?? 0;
          deletedScansCount = scanRes.deletedCount ?? 0;
        });
        return { deletedScansCount, deletedEvidenceCount };
      } catch (err) {
        if (!anyDeleteSucceeded && isTransactionUnsupportedError(err)) {
          useFallback = true;
        } else {
          throw new ScanPersistenceError(
            'PERSISTENCE_FAILED',
            'Failed to delete user scan history atomically',
          );
        }
      } finally {
        await session.endSession();
      }

      if (useFallback) {
        const [evRes, scanRes] = await Promise.all([
          this.evidenceModel.deleteMany(filter),
          this.scanModel.deleteMany(filter),
        ]);
        return {
          deletedScansCount: scanRes.deletedCount ?? 0,
          deletedEvidenceCount: evRes.deletedCount ?? 0,
        };
      }
    }

    const [evRes, scanRes] = await Promise.all([
      this.evidenceModel.deleteMany(filter),
      this.scanModel.deleteMany(filter),
    ]);
    return {
      deletedScansCount: scanRes.deletedCount ?? 0,
      deletedEvidenceCount: evRes.deletedCount ?? 0,
    };
  }

  private async tryStartSession(): Promise<ClientSession | null> {
    const startSession = this.scanModel.db?.startSession;
    if (typeof startSession !== 'function') {
      return null;
    }
    try {
      return await this.scanModel.db.startSession();
    } catch (err) {
      if (isTransactionUnsupportedError(err)) {
        return null;
      }
      throw new ScanPersistenceError(
        'PERSISTENCE_FAILED',
        'Failed to start database session',
      );
    }
  }

  private async persistWithCompensatingCleanup(
    scanDoc: NewScanInput,
    evidenceDocs: NewDetailedEvidenceInput[],
  ): Promise<void> {
    let scanCreated = false;
    try {
      await this.scanModel.create(scanDoc);
      scanCreated = true;
      if (evidenceDocs.length > 0) {
        await this.evidenceModel.insertMany(evidenceDocs);
      }
    } catch (writeErr) {
      if (isDuplicateKeyError(writeErr)) {
        throw new ScanPersistenceError(
          'DUPLICATE_SCAN_ID',
          'A scan with this scanId already exists',
        );
      }

      if (scanCreated) {
        try {
          await Promise.all([
            this.evidenceModel.deleteMany({
              scanId: scanDoc.scanId,
              firebaseUid: scanDoc.firebaseUid,
            }),
            this.scanModel.deleteMany({
              scanId: scanDoc.scanId,
              firebaseUid: scanDoc.firebaseUid,
            }),
          ]);
        } catch {
          throw new ScanPersistenceError(
            'CLEANUP_FAILED',
            'Scan persistence failed and compensating cleanup did not complete',
          );
        }
      }

      throw new ScanPersistenceError(
        'PERSISTENCE_FAILED',
        'Failed to persist scan and evidence; partial writes were rolled back',
      );
    }
  }
}
