export type ScanType = 'URL' | 'MESSAGE' | 'FILE';

export type ThreatVerdict =
  | 'SAFE'
  | 'MALICIOUS'
  | 'SUSPICIOUS'
  | 'INCONCLUSIVE';

export type EvidenceSeverity = 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export type EvidenceConfidence = 'LOW' | 'MEDIUM' | 'HIGH';

export type EvidenceReliability = 'UNRELIABLE' | 'LOW' | 'MEDIUM' | 'HIGH';

export type EvidenceOrigin = 'LOCAL' | 'PROVIDER';

export type AssessmentLevel =
  | 'INSUFFICIENT_EVIDENCE'
  | 'LOW_COVERAGE'
  | 'MODERATE_COVERAGE'
  | 'HIGH_COVERAGE';

export interface ThreatEvidence {
  source: string;
  origin?: EvidenceOrigin;
  indicatorType: string;
  indicatorValue?: string;
  severity: EvidenceSeverity;
  confidence: EvidenceConfidence;
  reliability: EvidenceReliability;
  timestamp: string;
  explanation: string;
}

export type ProviderQueryStatus =
  | 'COMPLETED'
  | 'UNAVAILABLE'
  | 'TIMEOUT'
  | 'RATE_LIMITED'
  | 'MALFORMED_RESPONSE'
  | 'ERROR';

export type ProviderErrorCategory =
  | 'NONE'
  | 'UNAVAILABLE'
  | 'TIMEOUT'
  | 'RATE_LIMITED'
  | 'MALFORMED_RESPONSE'
  | 'INTERNAL_ERROR';

export interface ProviderDetectionInfo {
  maliciousCount: number;
  suspiciousCount: number;
  harmlessCount: number;
  undetectedCount: number;
  totalEngines: number;
  categories: string[];
}

export interface ProviderResult {
  providerName: string;
  available: boolean;
  queryStatus: ProviderQueryStatus;
  detection?: ProviderDetectionInfo;
  errorCategory: ProviderErrorCategory;
  evidence: ThreatEvidence[];
}

export interface ProviderStatusSummary {
  providerName: string;
  available: boolean;
  queryStatus: ProviderQueryStatus;
  errorCategory: ProviderErrorCategory;
}

export interface ScanResult {
  scanId: string;
  scanType: ScanType;
  verdict: ThreatVerdict;
  assessmentLevel: AssessmentLevel;
  evidenceSummary: ThreatEvidence[];
  appliedRules: string[];
  explanation: string;
  providerStatus: ProviderStatusSummary[];
  createdAt: string;
}
