import type {
  AssessmentLevel,
  ProviderDetectionInfo,
  ProviderResult,
  ProviderStatusSummary,
  ScanResult,
  ScanType,
  ThreatEvidence,
  ThreatVerdict,
} from './threat.types.js';

export interface VerdictThresholds {
  /**
   * Minimum malicious engine detections from a completed provider for MALICIOUS.
   * Provisional development heuristic (not empirically calibrated).
   */
  minMaliciousEngines: number;
  /** Minimum suspicious engine detections to classify as SUSPICIOUS. */
  minSuspiciousEngines: number;
  /** Minimum total engines & harmless engines required from a completed provider for SAFE. */
  minEnginesForSafe: number;
  minHarmlessEnginesForSafe: number;
}

export const DEFAULT_VERDICT_THRESHOLDS: VerdictThresholds = {
  minMaliciousEngines: 3,
  minSuspiciousEngines: 1,
  minEnginesForSafe: 50,
  minHarmlessEnginesForSafe: 30,
};

export interface EvidenceTrustPolicy {
  /** Provider names whose evidence is trusted to assert HIGH/CRITICAL escalation. */
  trustedProviders: ReadonlySet<string> | readonly string[];
  /** Local evidence sources trusted to assert HIGH/CRITICAL escalation. */
  trustedLocalSources: ReadonlySet<string> | readonly string[];
}

export const DEFAULT_EVIDENCE_TRUST_POLICY: EvidenceTrustPolicy = {
  trustedProviders: [],
  trustedLocalSources: ['url-heuristics', 'local-policy', 'message-heuristics'],
};

export interface VerdictEngineInput {
  scanId: string;
  scanType: ScanType;
  providerResults: ProviderResult[];
  localEvidence?: ThreatEvidence[];
  trustPolicy?: EvidenceTrustPolicy;
  now?: Date;
}

function toLookupSet(values: ReadonlySet<string> | readonly string[]): Set<string> {
  const result = new Set<string>();
  for (const value of values) {
    const normalized = value.trim().toLowerCase();
    if (normalized) result.add(normalized);
  }
  return result;
}

function isNonNegativeSafeInt(value: number): boolean {
  return Number.isInteger(value) && value >= 0;
}

export function hasValidDetectionMetrics(
  detection: ProviderDetectionInfo | undefined,
): detection is ProviderDetectionInfo {
  if (!detection) return false;
  const {
    maliciousCount,
    suspiciousCount,
    harmlessCount,
    undetectedCount,
    totalEngines,
  } = detection;

  if (
    !isNonNegativeSafeInt(totalEngines) ||
    !isNonNegativeSafeInt(maliciousCount) ||
    !isNonNegativeSafeInt(suspiciousCount) ||
    !isNonNegativeSafeInt(harmlessCount) ||
    !isNonNegativeSafeInt(undetectedCount)
  ) {
    return false;
  }

  if (totalEngines <= 0) return false;

  if (
    maliciousCount > totalEngines ||
    suspiciousCount > totalEngines ||
    harmlessCount > totalEngines ||
    undetectedCount > totalEngines
  ) {
    return false;
  }

  return (
    maliciousCount + suspiciousCount + harmlessCount + undetectedCount <=
    totalEngines
  );
}

/**
 * Normalizes provider results without mutating caller-owned objects:
 * - Duplicate or empty providerName entries are all reclassified as MALFORMED_RESPONSE.
 * - Completed entries with invalid/inconsistent detection metrics are reclassified as MALFORMED_RESPONSE.
 */
function normalizeProviderResults(rawResults: ProviderResult[]): {
  normalizedResults: ProviderResult[];
  hasDuplicateProviders: boolean;
} {
  const counts = new Map<string, number>();
  for (const result of rawResults) {
    const key = result.providerName.trim().toLowerCase();
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }

  let hasDuplicateProviders = false;
  const normalizedResults = rawResults.map((result): ProviderResult => {
    const key = result.providerName.trim().toLowerCase();
    const isDuplicateOrEmpty = !key || (counts.get(key) ?? 0) > 1;
    if (isDuplicateOrEmpty) {
      if (key && (counts.get(key) ?? 0) > 1) {
        hasDuplicateProviders = true;
      }
      return {
        providerName: result.providerName,
        available: false,
        queryStatus: 'MALFORMED_RESPONSE',
        errorCategory: 'MALFORMED_RESPONSE',
        evidence: [],
      };
    }

    const claimsCompleted =
      result.available &&
      result.queryStatus === 'COMPLETED' &&
      result.errorCategory === 'NONE';
    if (claimsCompleted && !hasValidDetectionMetrics(result.detection)) {
      return {
        providerName: result.providerName,
        available: false,
        queryStatus: 'MALFORMED_RESPONSE',
        errorCategory: 'MALFORMED_RESPONSE',
        evidence: [],
      };
    }

    return result;
  });

  return { normalizedResults, hasDuplicateProviders };
}

function isCompletedProvider(result: ProviderResult): boolean {
  return (
    result.available &&
    result.queryStatus === 'COMPLETED' &&
    result.errorCategory === 'NONE' &&
    hasValidDetectionMetrics(result.detection)
  );
}

function meetsHighSeverityEscalationCriteria(ev: ThreatEvidence): boolean {
  return (
    ev.severity === 'CRITICAL' ||
    (ev.severity === 'HIGH' &&
      ev.reliability === 'HIGH' &&
      ev.confidence !== 'LOW')
  );
}

function hasStrongMaliciousSignal(
  result: ProviderResult,
  thresholds: VerdictThresholds,
  trustedProviders: Set<string>,
): boolean {
  if (!isCompletedProvider(result) || !result.detection) return false;
  const { maliciousCount } = result.detection;

  if (maliciousCount >= thresholds.minMaliciousEngines) return true;

  const isTrustedProvider = trustedProviders.has(
    result.providerName.trim().toLowerCase(),
  );
  if (!isTrustedProvider) return false;

  return result.evidence.some((ev) => meetsHighSeverityEscalationCriteria(ev));
}

function hasStrongSafeSignal(
  result: ProviderResult,
  thresholds: VerdictThresholds,
): boolean {
  if (!isCompletedProvider(result) || !result.detection) return false;
  const { maliciousCount, suspiciousCount, harmlessCount, totalEngines } =
    result.detection;

  return (
    totalEngines >= thresholds.minEnginesForSafe &&
    harmlessCount >= thresholds.minHarmlessEnginesForSafe &&
    maliciousCount === 0 &&
    suspiciousCount === 0 &&
    !result.evidence.some(
      (ev) =>
        ev.severity === 'CRITICAL' ||
        ev.severity === 'HIGH' ||
        ev.severity === 'MEDIUM',
    )
  );
}

function hasSuspiciousSignal(
  result: ProviderResult,
  thresholds: VerdictThresholds,
): boolean {
  if (isCompletedProvider(result) && result.detection) {
    if (
      result.detection.maliciousCount > 0 ||
      result.detection.suspiciousCount >= thresholds.minSuspiciousEngines
    ) {
      return true;
    }
  }

  return result.evidence.some(
    (ev) =>
      ev.severity === 'CRITICAL' ||
      ev.severity === 'HIGH' ||
      ev.severity === 'MEDIUM',
  );
}

function computeAssessmentLevel(
  completedProviders: ProviderResult[],
  allProviders: ProviderResult[],
): AssessmentLevel {
  if (allProviders.length === 0 || completedProviders.length === 0) {
    return 'INSUFFICIENT_EVIDENCE';
  }
  const maxEngines = Math.max(
    ...completedProviders.map((p) => p.detection?.totalEngines ?? 0),
  );
  const hasFailures = completedProviders.length < allProviders.length;

  if (maxEngines >= 50 && !hasFailures) return 'HIGH_COVERAGE';
  if (maxEngines >= 20) return 'MODERATE_COVERAGE';
  if (maxEngines >= 1) return 'LOW_COVERAGE';
  return 'INSUFFICIENT_EVIDENCE';
}

export function evaluateThreatVerdict(
  input: VerdictEngineInput,
  thresholds: VerdictThresholds = DEFAULT_VERDICT_THRESHOLDS,
): ScanResult {
  const createdAt = (input.now ?? new Date()).toISOString();
  const localEvidence = input.localEvidence ?? [];
  const trustPolicy = input.trustPolicy ?? DEFAULT_EVIDENCE_TRUST_POLICY;
  const trustedProviders = toLookupSet(trustPolicy.trustedProviders);
  const trustedLocalSources = toLookupSet(trustPolicy.trustedLocalSources);

  const { normalizedResults: providerResults, hasDuplicateProviders } =
    normalizeProviderResults(input.providerResults);

  const completedProviders = providerResults.filter(isCompletedProvider);
  const failedProviders = providerResults.filter((p) => !isCompletedProvider(p));

  const providerStatus: ProviderStatusSummary[] = providerResults.map((p) => ({
    providerName: p.providerName,
    available: p.available,
    queryStatus: p.queryStatus,
    errorCategory: p.errorCategory,
  }));

  const evidenceSummary: ThreatEvidence[] = [
    ...localEvidence,
    ...providerResults.flatMap((p) => p.evidence),
  ];

  const assessmentLevel = computeAssessmentLevel(
    completedProviders,
    providerResults,
  );

  const strongMaliciousProviders = completedProviders.filter((p) =>
    hasStrongMaliciousSignal(p, thresholds, trustedProviders),
  );
  const strongSafeProviders = completedProviders.filter((p) =>
    hasStrongSafeSignal(p, thresholds),
  );
  const suspiciousProviders = providerResults.filter((p) =>
    hasSuspiciousSignal(p, thresholds),
  );
  const hasLocalCriticalOrHigh = localEvidence.some(
    (ev) =>
      ev.origin !== 'PROVIDER' &&
      trustedLocalSources.has(ev.source.trim().toLowerCase()) &&
      meetsHighSeverityEscalationCriteria(ev),
  );
  const hasLocalSuspicious = localEvidence.some(
    (ev) =>
      ev.severity === 'MEDIUM' ||
      ev.severity === 'HIGH' ||
      ev.severity === 'CRITICAL',
  );

  const appliedRules: string[] = [];
  if (hasDuplicateProviders) {
    appliedRules.push('DUPLICATE_PROVIDER_IDENTITY');
  }
  let verdict: ThreatVerdict;
  let explanation: string;

  // Rule 1: Conflicting reliable providers (strong malicious vs. strong safe) -> SUSPICIOUS
  if (
    strongMaliciousProviders.length > 0 &&
    strongSafeProviders.length > 0
  ) {
    verdict = 'SUSPICIOUS';
    appliedRules.push('CONFLICTING_PROVIDER_EVIDENCE');
    explanation =
      'Providers returned conflicting results (strong malicious detections from one source and clean high-coverage results from another). Classified as SUSPICIOUS for caution.';
  }
  // Rule 2: Strong credible malicious evidence without contradiction -> MALICIOUS
  else if (strongMaliciousProviders.length > 0 || hasLocalCriticalOrHigh) {
    verdict = 'MALICIOUS';
    appliedRules.push('STRONG_MALICIOUS_EVIDENCE');
    explanation =
      'Credible high-severity threat detections met the deterministic MALICIOUS threshold.';
  }
  // Rule 3: Concerning / unconfirmed indicators -> SUSPICIOUS
  else if (suspiciousProviders.length > 0 || hasLocalSuspicious) {
    verdict = 'SUSPICIOUS';
    appliedRules.push('SUSPICIOUS_INDICATORS_PRESENT');
    explanation =
      'Low-volume detections or suspicious indicators were observed without meeting confirmed malicious thresholds.';
  }
  // Rule 4: SAFE requires complete, reliable, high-coverage low-risk evidence
  else if (
    providerResults.length > 0 &&
    failedProviders.length === 0 &&
    strongSafeProviders.length === completedProviders.length &&
    !hasLocalSuspicious
  ) {
    verdict = 'SAFE';
    appliedRules.push('SAFE_MINIMUM_EVIDENCE_MET');
    explanation =
      'All queried providers completed with high engine coverage, zero malicious/suspicious detections, and no suspicious local indicators.';
  }
  // Rule 5: Missing, unavailable, or insufficient coverage -> INCONCLUSIVE (never SAFE)
  else {
    verdict = 'INCONCLUSIVE';
    if (providerResults.length === 0) {
      appliedRules.push('NO_PROVIDER_EVIDENCE');
      explanation =
        'No threat intelligence providers were queried; cannot classify as SAFE.';
    } else if (failedProviders.length > 0 && completedProviders.length === 0) {
      appliedRules.push('ALL_PROVIDERS_UNAVAILABLE_OR_FAILED');
      explanation =
        'All threat intelligence provider queries failed, timed out, or were unavailable. Provider failures are not treated as malicious or safe.';
    } else if (failedProviders.length > 0) {
      appliedRules.push('INCOMPLETE_PROVIDER_COVERAGE');
      explanation =
        'One or more threat intelligence providers failed or returned incomplete results; coverage is insufficient for a SAFE verdict.';
    } else {
      appliedRules.push('INSUFFICIENT_ENGINE_COVERAGE');
      explanation =
        'Completed provider results had zero detections but did not meet minimum engine coverage thresholds for a SAFE verdict.';
    }
  }

  return {
    scanId: input.scanId,
    scanType: input.scanType,
    verdict,
    assessmentLevel,
    evidenceSummary,
    appliedRules,
    explanation,
    providerStatus,
    createdAt,
  };
}
