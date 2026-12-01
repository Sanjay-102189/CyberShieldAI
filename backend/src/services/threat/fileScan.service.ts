import { randomUUID } from 'node:crypto';
import {
  analyzeFileBuffer,
  type StaticFileIndicatorCode,
  type SupportedFileExtension,
} from '../../domain/threat/fileAnalyzer.js';
import type {
  ProviderResult,
  ScanResult,
} from '../../domain/threat/threat.types.js';
import type {
  FileHashAnalysisInput,
  ThreatIntelProvider,
} from '../../domain/threat/threatProvider.interface.js';
import {
  DEFAULT_EVIDENCE_TRUST_POLICY,
  evaluateThreatVerdict,
  type EvidenceTrustPolicy,
} from '../../domain/threat/verdictEngine.js';

export const DEFAULT_FILE_PROVIDER_TIMEOUT_MS = 8000;

export interface FileScanRequest {
  fileName: string;
  buffer: Buffer;
  allowHashLookup?: boolean;
}

export interface SanitizedFileSummary {
  fileExtension: SupportedFileExtension;
  detectedMimeType: string;
  sizeBytes: number;
  staticIndicators: StaticFileIndicatorCode[];
  hashLookupPerformed: boolean;
}

export interface FileScanOutput extends ScanResult {
  scanType: 'FILE';
  fileSummary: SanitizedFileSummary;
}

export interface FileScanServiceOptions {
  providers?: readonly ThreatIntelProvider[];
  hashLookupEnabledByConfig?: boolean;
  providerTimeoutMs?: number;
  trustPolicy?: EvidenceTrustPolicy;
  now?: () => Date;
}

function createAbortError(reason?: unknown): Error {
  if (reason instanceof Error && reason.name === 'AbortError') {
    return reason;
  }
  const err = new Error('File scan was aborted');
  err.name = 'AbortError';
  return err;
}

function isAbortError(err: unknown): boolean {
  return err instanceof Error && err.name === 'AbortError';
}

export class FileScanService {
  private readonly providers: readonly ThreatIntelProvider[];
  private readonly hashLookupEnabledByConfig: boolean;
  private readonly providerTimeoutMs: number;
  private readonly trustPolicy: EvidenceTrustPolicy;
  private readonly now: () => Date;

  constructor(options: FileScanServiceOptions = {}) {
    const timeoutMs =
      options.providerTimeoutMs ?? DEFAULT_FILE_PROVIDER_TIMEOUT_MS;
    if (!Number.isInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 30_000) {
      throw new RangeError(
        'providerTimeoutMs must be an integer between 100 and 30000',
      );
    }

    this.providers = [...(options.providers ?? [])];
    this.hashLookupEnabledByConfig = options.hashLookupEnabledByConfig ?? false;
    this.providerTimeoutMs = timeoutMs;
    this.trustPolicy = options.trustPolicy ?? DEFAULT_EVIDENCE_TRUST_POLICY;
    this.now = options.now ?? (() => new Date());
  }

  async scanFile(
    request: FileScanRequest,
    signal?: AbortSignal,
  ): Promise<FileScanOutput> {
    if (signal?.aborted) {
      throw createAbortError(signal.reason);
    }

    const scanTime = this.now();
    const analyzed = await analyzeFileBuffer({
      fileName: request.fileName,
      buffer: request.buffer,
      now: scanTime,
    });

    if (signal?.aborted) {
      throw createAbortError(signal.reason);
    }

    const shouldQueryHashProviders =
      this.hashLookupEnabledByConfig && request.allowHashLookup === true;

    const hashProviders = shouldQueryHashProviders
      ? this.providers.filter(
          (
            p,
          ): p is ThreatIntelProvider & {
            analyzeFileHash: NonNullable<ThreatIntelProvider['analyzeFileHash']>;
          } => typeof p.analyzeFileHash === 'function',
        )
      : [];

    const hashInput: FileHashAnalysisInput = {
      sha256: analyzed.sha256,
      fileExtension: analyzed.fileExtension,
      detectedMimeType: analyzed.detectedMimeType,
      sizeBytes: analyzed.sizeBytes,
    };

    const providerResults =
      hashProviders.length > 0
        ? await Promise.all(
            hashProviders.map((provider) =>
              this.queryProviderWithTimeout(provider, hashInput, signal),
            ),
          )
        : [];

    if (signal?.aborted) {
      throw createAbortError(signal.reason);
    }

    const verdictResult = evaluateThreatVerdict({
      scanId: randomUUID(),
      scanType: 'FILE',
      providerResults,
      localEvidence: analyzed.localEvidence,
      trustPolicy: {
        ...this.trustPolicy,
        trustedLocalSources: [
          ...this.trustPolicy.trustedLocalSources,
          // Deliberately exclude file-static-analyzer from high-severity MALICIOUS escalation
          // without external corroboration; static indicators remain SUSPICIOUS evidence.
        ],
      },
      now: scanTime,
    });

    return {
      ...verdictResult,
      scanType: 'FILE',
      fileSummary: {
        fileExtension: analyzed.fileExtension,
        detectedMimeType: analyzed.detectedMimeType,
        sizeBytes: analyzed.sizeBytes,
        staticIndicators: analyzed.staticIndicators,
        hashLookupPerformed: hashProviders.length > 0,
      },
    };
  }

  private async queryProviderWithTimeout(
    provider: ThreatIntelProvider & {
      analyzeFileHash: NonNullable<ThreatIntelProvider['analyzeFileHash']>;
    },
    input: FileHashAnalysisInput,
    externalSignal?: AbortSignal,
  ): Promise<ProviderResult> {
    if (externalSignal?.aborted) {
      throw createAbortError(externalSignal.reason);
    }

    const internalController = new AbortController();
    let timedOut = false;
    let cancelledExternally = false;
    let timeoutId: ReturnType<typeof setTimeout> | undefined;
    let onExternalAbort: (() => void) | undefined;

    const racePromise = new Promise<ProviderResult>((resolve, reject) => {
      onExternalAbort = (): void => {
        cancelledExternally = true;
        internalController.abort(externalSignal?.reason);
        reject(createAbortError(externalSignal?.reason));
      };

      if (externalSignal) {
        externalSignal.addEventListener('abort', onExternalAbort, {
          once: true,
        });
      }

      timeoutId = setTimeout(() => {
        if (cancelledExternally) return;
        timedOut = true;
        internalController.abort();
        resolve({
          providerName: provider.name,
          available: false,
          queryStatus: 'TIMEOUT',
          errorCategory: 'TIMEOUT',
          evidence: [],
        });
      }, this.providerTimeoutMs);

      Promise.resolve()
        .then(() => provider.analyzeFileHash(input, internalController.signal))
        .then(
          (res) => {
            if (cancelledExternally) return;
            if (timedOut) {
              resolve({
                providerName: provider.name,
                available: false,
                queryStatus: 'TIMEOUT',
                errorCategory: 'TIMEOUT',
                evidence: [],
              });
              return;
            }
            resolve(res);
          },
          (err) => {
            if (cancelledExternally || isAbortError(err)) {
              if (timedOut) {
                resolve({
                  providerName: provider.name,
                  available: false,
                  queryStatus: 'TIMEOUT',
                  errorCategory: 'TIMEOUT',
                  evidence: [],
                });
                return;
              }
              if (externalSignal?.aborted) {
                reject(createAbortError(externalSignal.reason));
                return;
              }
            }
            resolve({
              providerName: provider.name,
              available: false,
              queryStatus: 'UNAVAILABLE',
              errorCategory: 'UNAVAILABLE',
              evidence: [],
            });
          },
        );
    });

    try {
      return await racePromise;
    } finally {
      if (timeoutId !== undefined) {
        clearTimeout(timeoutId);
      }
      if (externalSignal && onExternalAbort) {
        externalSignal.removeEventListener('abort', onExternalAbort);
      }
    }
  }
}
