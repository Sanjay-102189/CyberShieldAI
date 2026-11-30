import type {
  AssessmentLevel,
  ProviderStatusSummary,
  ScanType,
  ThreatEvidence,
  ThreatVerdict,
} from '../../domain/threat/threat.types.js';
import {
  ScanPersistenceError,
  type DeleteAllScansResult,
  type DeleteScanResult,
  type ListScansQuery,
  type PaginatedScansResult,
  type ScanRepository,
} from '../../repositories/scan.repository.js';
import type {
  SanitizedScanTarget,
  UrlScanOutput,
  UrlScanRequest,
  UrlScanService,
} from './urlScan.service.js';
import type {
  MessageScanOutput,
  MessageScanRequest,
  MessageScanService,
  SanitizedMessageSummary,
} from './messageScan.service.js';

export const PERSISTENCE_WARNING_MESSAGE =
  'Scan completed, but history could not be saved. This result may not appear in scan history.';

export interface PersistedUrlScanApplicationResult extends UrlScanOutput {
  persisted: true;
  expiresAt: string;
}

export interface UnpersistedUrlScanApplicationResult extends UrlScanOutput {
  persisted: false;
  persistenceWarning: string;
  expiresAt?: never;
}

export type UrlScanApplicationResult =
  | PersistedUrlScanApplicationResult
  | UnpersistedUrlScanApplicationResult;

export interface PersistedMessageScanApplicationResult
  extends MessageScanOutput {
  persisted: true;
  expiresAt: string;
}

export interface UnpersistedMessageScanApplicationResult
  extends MessageScanOutput {
  persisted: false;
  persistenceWarning: string;
}

export type MessageScanApplicationResult =
  | PersistedMessageScanApplicationResult
  | UnpersistedMessageScanApplicationResult;

export type ListScansApplicationQuery = Omit<ListScansQuery, 'firebaseUid'>;

export interface ScanDetailApplicationResult {
  scanId: string;
  scanType: ScanType;
  verdict: ThreatVerdict;
  assessmentLevel: AssessmentLevel;
  target?: SanitizedScanTarget;
  messageSummary?: SanitizedMessageSummary;
  evidenceAvailable: boolean;
  evidenceRetentionExpired: boolean;
  evidenceSummary: ThreatEvidence[];
  appliedRules: string[];
  explanation: string;
  providerStatus: ProviderStatusSummary[];
  createdAt: string;
  expiresAt: string;
}

export type ScanApplicationRepository = Pick<
  ScanRepository,
  | 'persistUrlScan'
  | 'persistMessageScan'
  | 'listUserScans'
  | 'findScanWithEvidence'
  | 'deleteUserScan'
  | 'deleteAllUserScans'
>;

export interface ScanApplicationServiceOptions {
  urlScanService: Pick<UrlScanService, 'scanUrl'>;
  messageScanService?: Pick<MessageScanService, 'scanMessage'>;
  scanRepository: ScanApplicationRepository;
}

function createAbortError(reason?: unknown): Error {
  if (reason instanceof Error && reason.name === 'AbortError') {
    return reason;
  }
  const message =
    typeof reason === 'string' && reason.trim().length > 0
      ? reason
      : 'URL scan was cancelled';
  const err = new Error(message);
  err.name = 'AbortError';
  return err;
}

function assertNonEmptyFirebaseUid(firebaseUid: string): string {
  const uid = firebaseUid.trim();
  if (!uid) {
    throw new ScanPersistenceError(
      'INVALID_INPUT',
      'firebaseUid must be a non-empty string',
    );
  }
  return uid;
}

export class ScanApplicationService {
  private readonly urlScanService: Pick<UrlScanService, 'scanUrl'>;
  private readonly messageScanService?: Pick<MessageScanService, 'scanMessage'>;
  private readonly scanRepository: ScanApplicationRepository;

  constructor(options: ScanApplicationServiceOptions) {
    this.urlScanService = options.urlScanService;
    this.messageScanService = options.messageScanService;
    this.scanRepository = options.scanRepository;
  }

  async executeAndPersistUrlScan(
    firebaseUid: string,
    request: UrlScanRequest,
    signal?: AbortSignal,
  ): Promise<UrlScanApplicationResult> {
    if (signal?.aborted) {
      throw createAbortError(signal.reason);
    }

    const uid = assertNonEmptyFirebaseUid(firebaseUid);

    const scanOutput = await this.urlScanService.scanUrl(
      { url: request.url },
      signal,
    );

    if (signal?.aborted) {
      throw createAbortError(signal.reason);
    }

    try {
      const persistedResult = await this.scanRepository.persistUrlScan(
        uid,
        scanOutput,
      );
      return {
        ...scanOutput,
        persisted: true,
        expiresAt: persistedResult.scan.expiresAt,
      };
    } catch (err) {
      if (err instanceof ScanPersistenceError) {
        return {
          ...scanOutput,
          persisted: false,
          persistenceWarning: PERSISTENCE_WARNING_MESSAGE,
        };
      }
      throw err;
    }
  }

  async executeAndPersistMessageScan(
    firebaseUid: string,
    request: MessageScanRequest,
    signal?: AbortSignal,
  ): Promise<MessageScanApplicationResult> {
    if (signal?.aborted) {
      throw createAbortError(signal.reason);
    }

    if (!this.messageScanService) {
      throw new Error('MessageScanService is not configured');
    }

    const uid = assertNonEmptyFirebaseUid(firebaseUid);

    const scanOutput = await this.messageScanService.scanMessage(
      request,
      signal,
    );

    if (signal?.aborted) {
      throw createAbortError(signal.reason);
    }

    try {
      const persistedResult = await this.scanRepository.persistMessageScan(
        uid,
        scanOutput,
      );
      return {
        ...scanOutput,
        persisted: true,
        expiresAt: persistedResult.scan.expiresAt,
      };
    } catch (err) {
      if (err instanceof ScanPersistenceError) {
        return {
          ...scanOutput,
          persisted: false,
          persistenceWarning: PERSISTENCE_WARNING_MESSAGE,
        };
      }
      throw err;
    }
  }

  async listScans(
    firebaseUid: string,
    query: ListScansApplicationQuery = {},
  ): Promise<PaginatedScansResult> {
    const uid = assertNonEmptyFirebaseUid(firebaseUid);
    return this.scanRepository.listUserScans({
      ...query,
      firebaseUid: uid,
    });
  }

  async getScanDetails(
    firebaseUid: string,
    scanId: string,
    now?: Date,
  ): Promise<ScanDetailApplicationResult | null> {
    const uid = assertNonEmptyFirebaseUid(firebaseUid);
    const detail = await this.scanRepository.findScanWithEvidence(
      uid,
      scanId,
      now,
    );
    if (!detail) {
      return null;
    }

    return {
      scanId: detail.scan.scanId,
      scanType: detail.scan.scanType,
      verdict: detail.scan.verdict,
      assessmentLevel: detail.scan.assessmentLevel,
      ...(detail.scan.target !== undefined ? { target: detail.scan.target } : {}),
      ...(detail.scan.messageSummary !== undefined
        ? { messageSummary: detail.scan.messageSummary }
        : {}),
      evidenceAvailable: detail.evidenceAvailable,
      evidenceRetentionExpired: detail.evidenceRetentionExpired,
      evidenceSummary: detail.evidence.map((ev) => ({
        source: ev.source,
        origin: ev.origin,
        indicatorType: ev.indicatorType,
        ...(ev.indicatorValue !== undefined
          ? { indicatorValue: ev.indicatorValue }
          : {}),
        severity: ev.severity,
        confidence: ev.confidence,
        reliability: ev.reliability,
        timestamp: ev.timestamp,
        explanation: ev.explanation,
      })),
      appliedRules: detail.scan.appliedRules,
      explanation: detail.scan.explanation,
      providerStatus: detail.scan.providerStatus,
      createdAt: detail.scan.createdAt,
      expiresAt: detail.scan.expiresAt,
    };
  }

  async deleteScan(
    firebaseUid: string,
    scanId: string,
    now?: Date,
  ): Promise<DeleteScanResult> {
    const uid = assertNonEmptyFirebaseUid(firebaseUid);
    return this.scanRepository.deleteUserScan(uid, scanId, now);
  }

  async deleteAllScans(firebaseUid: string): Promise<DeleteAllScansResult> {
    const uid = assertNonEmptyFirebaseUid(firebaseUid);
    return this.scanRepository.deleteAllUserScans(uid);
  }
}
