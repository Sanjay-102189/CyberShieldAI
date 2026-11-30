import type {
  AssessmentLevel,
  EvidenceConfidence,
  EvidenceOrigin,
  EvidenceReliability,
  EvidenceSeverity,
  ProviderErrorCategory,
  ProviderQueryStatus,
  ScanType,
  ThreatVerdict,
} from '../threat/threat.types.js';

export type AIRiskLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'UNKNOWN';

export function mapVerdictToRiskLevel(verdict: ThreatVerdict): AIRiskLevel {
  switch (verdict) {
    case 'SAFE':
      return 'LOW';
    case 'SUSPICIOUS':
      return 'MEDIUM';
    case 'MALICIOUS':
      return 'HIGH';
    case 'INCONCLUSIVE':
      return 'UNKNOWN';
  }
}

export interface AISanitizedEvidenceItem {
  source: string;
  origin: EvidenceOrigin;
  indicatorType: string;
  severity: EvidenceSeverity;
  confidence: EvidenceConfidence;
  reliability: EvidenceReliability;
  summary: string;
}

export interface AIProviderStatusItem {
  providerName: string;
  available: boolean;
  queryStatus: ProviderQueryStatus;
  errorCategory: ProviderErrorCategory;
}

export interface AIExplanationInput {
  scanType: ScanType;
  verdict: ThreatVerdict;
  assessmentLevel: AssessmentLevel;
  appliedRuleDescriptions: string[];
  providerStatus: AIProviderStatusItem[];
  evidenceAvailable: boolean;
  evidenceRetentionExpired: boolean;
  evidenceCount: number;
  evidenceSummaries: AISanitizedEvidenceItem[];
  retentionNote?: string;
}

export interface AIProviderStructuredOutput {
  summary: string;
  keyFindings: string[];
  recommendedActions: string[];
  limitations: string;
}

export interface AIExplanationResponse {
  scanId: string;
  verdict: ThreatVerdict;
  riskLevel: AIRiskLevel;
  generatedBy: 'ai' | 'fallback';
  providerName: string;
  generatedAt: string;
  explanation: AIProviderStructuredOutput;
}
