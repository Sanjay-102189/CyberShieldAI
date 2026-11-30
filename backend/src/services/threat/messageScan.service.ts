import { randomUUID } from 'node:crypto';
import {
  analyzeMessageText,
  type MessageSignalCategory,
} from '../../domain/threat/messageAnalyzer.js';
import type {
  AssessmentLevel,
  ProviderStatusSummary,
  ScanResult,
  ThreatEvidence,
  ThreatVerdict,
} from '../../domain/threat/threat.types.js';
import { extractAndValidateMessageUrls } from '../../domain/threat/urlExtractor.js';
import { evaluateThreatVerdict } from '../../domain/threat/verdictEngine.js';
import type { UrlScanOutput, UrlScanService } from './urlScan.service.js';

export type MessageChannel = 'sms' | 'email' | 'chat' | 'other';

export interface MessageScanRequest {
  message: string;
  channel?: MessageChannel;
}

export interface SanitizedMessageSummary {
  channel: MessageChannel;
  characterLength: number;
  extractedUrlCount: number;
  scannedUrlCount: number;
  malformedOrBlockedUrlCount: number;
  detectedCategories: MessageSignalCategory[];
}

export interface MessageScanOutput extends ScanResult {
  messageSummary: SanitizedMessageSummary;
}

export interface MessageScanServiceOptions {
  urlScanService: Pick<UrlScanService, 'scanUrl'>;
  now?: () => Date;
}

const ASSESSMENT_ORDER: Record<AssessmentLevel, number> = {
  INSUFFICIENT_EVIDENCE: 0,
  LOW_COVERAGE: 1,
  MODERATE_COVERAGE: 2,
  HIGH_COVERAGE: 3,
};

function createAbortError(reason?: unknown): Error {
  if (reason instanceof Error && reason.name === 'AbortError') {
    return reason;
  }
  const message =
    typeof reason === 'string' && reason.trim().length > 0
      ? reason
      : 'Message scan was cancelled';
  const err = new Error(message);
  err.name = 'AbortError';
  return err;
}

function minAssessmentLevel(
  a: AssessmentLevel,
  b: AssessmentLevel,
): AssessmentLevel {
  return ASSESSMENT_ORDER[a] <= ASSESSMENT_ORDER[b] ? a : b;
}

function sanitizeMessageEvidenceItem(ev: ThreatEvidence): ThreatEvidence {
  const sanitizedExplanation = ev.explanation
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 1000);

  return {
    source: ev.source,
    ...(ev.origin !== undefined ? { origin: ev.origin } : {}),
    indicatorType: ev.indicatorType,
    severity: ev.severity,
    confidence: ev.confidence,
    reliability: ev.reliability,
    timestamp: ev.timestamp,
    explanation: sanitizedExplanation,
  };
}

function computeMessageAssessmentLevel(
  urlOutputs: readonly UrlScanOutput[],
  localVerdict: ThreatVerdict,
  hasIncompleteOrTruncatedUrls: boolean,
): AssessmentLevel {
  if (urlOutputs.length === 0) {
    return localVerdict === 'MALICIOUS' || localVerdict === 'SUSPICIOUS'
      ? 'LOW_COVERAGE'
      : 'INSUFFICIENT_EVIDENCE';
  }

  let level: AssessmentLevel = urlOutputs[0]!.assessmentLevel;
  for (let i = 1; i < urlOutputs.length; i += 1) {
    level = minAssessmentLevel(level, urlOutputs[i]!.assessmentLevel);
  }

  if (hasIncompleteOrTruncatedUrls && ASSESSMENT_ORDER[level] > ASSESSMENT_ORDER.LOW_COVERAGE) {
    return 'LOW_COVERAGE';
  }

  return level;
}

function buildMessageExplanation(
  verdict: ThreatVerdict,
  urlCount: number,
  truncated: boolean,
  malformedOrBlockedCount: number,
): string {
  switch (verdict) {
    case 'MALICIOUS':
      return 'Message was classified as MALICIOUS due to high-confidence phishing indicators or malicious URL threat intelligence.';
    case 'SUSPICIOUS':
      return 'Message was classified as SUSPICIOUS due to social-engineering signals, suspicious/blocked URLs, or low-volume URL detections.';
    case 'SAFE':
      return 'All extracted URLs completed high-coverage threat checks with zero malicious or suspicious detections and no phishing indicators were found.';
    case 'INCONCLUSIVE':
    default:
      if (urlCount === 0 && malformedOrBlockedCount === 0 && !truncated) {
        return 'No URLs or phishing indicators were detected; absence of detected indicators does not establish that this message is safe.';
      }
      return 'Message scan is INCONCLUSIVE because URL threat coverage was incomplete, unavailable, truncated, or contained unvalidated URLs.';
  }
}

export class MessageScanService {
  private readonly urlScanService: Pick<UrlScanService, 'scanUrl'>;
  private readonly now: () => Date;

  constructor(options: MessageScanServiceOptions) {
    this.urlScanService = options.urlScanService;
    this.now = options.now ?? (() => new Date());
  }

  async scanMessage(
    request: MessageScanRequest,
    externalSignal?: AbortSignal,
  ): Promise<MessageScanOutput> {
    if (externalSignal?.aborted) {
      throw createAbortError(externalSignal.reason);
    }

    const scanTime = this.now();
    const extracted = extractAndValidateMessageUrls(request.message, {
      now: () => scanTime,
    });
    const analysis = analyzeMessageText(request.message, {
      now: () => scanTime,
      hasExternalUrls: extracted.validUniqueCount > 0,
    });

    const urlOutputs: UrlScanOutput[] = [];
    for (const validatedUrl of extracted.urlsToScan) {
      if (externalSignal?.aborted) {
        throw createAbortError(externalSignal.reason);
      }
      const urlResult = await this.urlScanService.scanUrl(
        { url: validatedUrl.normalizedUrl },
        externalSignal,
      );
      urlOutputs.push(urlResult);
    }

    if (externalSignal?.aborted) {
      throw createAbortError(externalSignal.reason);
    }

    const scanId = randomUUID();
    const localResult = evaluateThreatVerdict({
      scanId,
      scanType: 'MESSAGE',
      providerResults: [],
      localEvidence: [...analysis.evidence, ...extracted.evidence],
      now: scanTime,
    });

    const hasMaliciousUrl = urlOutputs.some((u) => u.verdict === 'MALICIOUS');
    const hasSuspiciousUrl = urlOutputs.some((u) => u.verdict === 'SUSPICIOUS');
    const allUrlsSafe =
      urlOutputs.length > 0 &&
      urlOutputs.every((u) => u.verdict === 'SAFE') &&
      !extracted.truncated &&
      extracted.malformedOrBlockedCount === 0;

    let verdict: ThreatVerdict;
    const ruleCodes = new Set<string>([
      ...analysis.ruleCodes,
      ...extracted.ruleCodes,
    ]);

    if (localResult.verdict === 'MALICIOUS' || hasMaliciousUrl) {
      verdict = 'MALICIOUS';
      if (hasMaliciousUrl) ruleCodes.add('MESSAGE_CONTAINS_MALICIOUS_URL');
    } else if (localResult.verdict === 'SUSPICIOUS' || hasSuspiciousUrl) {
      verdict = 'SUSPICIOUS';
      if (hasSuspiciousUrl) ruleCodes.add('MESSAGE_CONTAINS_SUSPICIOUS_URL');
    } else if (allUrlsSafe) {
      verdict = 'SAFE';
      ruleCodes.add('MESSAGE_ALL_URLS_SAFE');
    } else {
      verdict = 'INCONCLUSIVE';
      if (
        extracted.totalCandidates === 0 &&
        analysis.categories.length === 0
      ) {
        ruleCodes.add('MESSAGE_NO_URLS_OR_INDICATORS');
      } else {
        ruleCodes.add('MESSAGE_INCOMPLETE_URL_COVERAGE');
      }
    }

    for (const u of urlOutputs) {
      for (const rule of u.appliedRules) {
        ruleCodes.add(rule);
      }
    }

    const assessmentLevel = computeMessageAssessmentLevel(
      urlOutputs,
      localResult.verdict,
      extracted.truncated || extracted.malformedOrBlockedCount > 0,
    );

    const providerStatus: ProviderStatusSummary[] = urlOutputs.flatMap((u) =>
      u.providerStatus.map((s) => ({ ...s })),
    );

    const evidenceSummary: ThreatEvidence[] = [
      ...analysis.evidence,
      ...extracted.evidence,
      ...urlOutputs.flatMap((u) => u.evidenceSummary),
    ].map(sanitizeMessageEvidenceItem);

    const messageSummary: SanitizedMessageSummary = {
      channel: request.channel ?? 'other',
      characterLength: analysis.characterLength,
      extractedUrlCount: extracted.totalCandidates,
      scannedUrlCount: extracted.scannedCount,
      malformedOrBlockedUrlCount: extracted.malformedOrBlockedCount,
      detectedCategories: [...analysis.categories],
    };

    return {
      scanId,
      scanType: 'MESSAGE',
      verdict,
      assessmentLevel,
      messageSummary,
      evidenceSummary,
      appliedRules: Array.from(ruleCodes),
      explanation: buildMessageExplanation(
        verdict,
        extracted.scannedCount,
        extracted.truncated,
        extracted.malformedOrBlockedCount,
      ),
      providerStatus,
      createdAt: scanTime.toISOString(),
    };
  }
}
