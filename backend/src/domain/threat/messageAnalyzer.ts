import type { ThreatEvidence } from './threat.types.js';

export const MAX_MESSAGE_LENGTH = 10_000;

export type MessageValidationErrorCode = 'EMPTY_MESSAGE' | 'MESSAGE_TOO_LONG';

export class MessageValidationError extends Error {
  public readonly code: MessageValidationErrorCode;

  constructor(code: MessageValidationErrorCode, message: string) {
    super(message);
    this.name = 'MessageValidationError';
    this.code = code;
  }
}

export type MessageSignalCategory =
  | 'CREDENTIAL_REQUEST'
  | 'URGENCY'
  | 'IMPERSONATION'
  | 'FINANCIAL_LURE'
  | 'SUSPICIOUS_LINK_PATTERN';

export interface MessageAnalysisOptions {
  now?: () => Date;
  hasExternalUrls?: boolean;
}

export interface MessageAnalysisResult {
  characterLength: number;
  categories: MessageSignalCategory[];
  ruleCodes: string[];
  evidence: ThreatEvidence[];
}

const DEFENSIVE_WARNING_PHRASES = [
  'never share',
  'do not share',
  "don't share",
  'never give',
  'do not give',
  "don't give",
  'will never ask',
  "won't ask",
  'never send',
  'do not send',
  "don't send",
  'never disclose',
  'do not disclose',
  'never provide',
  'do not provide',
  'do not reply with',
  'never reply with',
];

const CREDENTIAL_ACTION_VERBS = [
  'share',
  'send',
  'reply',
  'enter',
  'confirm',
  'provide',
  'submit',
  'verify',
  'update',
  'reset',
  'validate',
  'give',
];

const CREDENTIAL_TARGETS = [
  'otp',
  'one-time password',
  'one time password',
  'verification code',
  'security code',
  'pin',
  'password',
  'passcode',
  'cvv',
  'card number',
  'seed phrase',
  'recovery phrase',
  'bank details',
  'login credentials',
  'account credentials',
];

const URGENCY_PHRASES = [
  'account suspended',
  'account will be suspended',
  'account has been suspended',
  'account locked',
  'account has been locked',
  'unauthorized login',
  'unauthorized access',
  'immediate action required',
  'act immediately',
  'act now',
  'within 24 hours',
  'within 12 hours',
  'final warning',
  'expires today',
  'will be closed',
  'will be deactivated',
  'legal action',
];

const IMPERSONATION_PHRASES = [
  'security team',
  'fraud department',
  'customer support',
  'tax department',
  'internal revenue',
  'hmrc',
  'customs clearance',
  'postal service',
  'bank alert',
  'official notice',
  'helpdesk',
  'admin team',
  'account department',
];

const FINANCIAL_LURE_PHRASES = [
  'you have won',
  'claim your prize',
  'lottery winner',
  'tax refund',
  'unclaimed funds',
  'wire transfer',
  'gift card',
  'crypto wallet',
  'bitcoin transfer',
  'inheritance',
  'cash reward',
];

const SUSPICIOUS_LINK_PHRASES = [
  'bit.ly/',
  'tinyurl.com/',
  't.co/',
  'goo.gl/',
  'ow.ly/',
  'is.gd/',
  'rb.gy/',
  'cutt.ly/',
  'hxxp://',
  'hxxps://',
  '[.]',
  'click here to verify',
  'tap the link below',
  'click the link below',
];

function containsWordOrPhrase(haystack: string, phrase: string): boolean {
  if (phrase.includes(' ') || phrase.includes('/') || phrase.includes('.')) {
    return haystack.includes(phrase);
  }
  const index = haystack.indexOf(phrase);
  if (index === -1) return false;

  let start = index;
  while (start !== -1) {
    const prev = start === 0 ? ' ' : haystack[start - 1]!;
    const afterIdx = start + phrase.length;
    const next = afterIdx >= haystack.length ? ' ' : haystack[afterIdx]!;
    const prevBoundary = prev < 'a' || prev > 'z';
    const nextBoundary = next < 'a' || next > 'z';
    if (prevBoundary && nextBoundary) {
      return true;
    }
    start = haystack.indexOf(phrase, start + 1);
  }
  return false;
}

function containsAnyPhrase(haystack: string, phrases: readonly string[]): boolean {
  for (const phrase of phrases) {
    if (containsWordOrPhrase(haystack, phrase)) {
      return true;
    }
  }
  return false;
}

function normalizeLinearWhitespace(text: string): string {
  return text.toLowerCase().replace(/\s+/g, ' ').trim();
}

function splitClauses(normalizedText: string): string[] {
  return normalizedText
    .split(/[.!?\n;]+/)
    .map((part) => part.trim())
    .filter((part) => part.length > 0);
}

export function analyzeMessageText(
  rawMessage: string,
  options: MessageAnalysisOptions = {},
): MessageAnalysisResult {
  if (typeof rawMessage !== 'string') {
    throw new MessageValidationError('EMPTY_MESSAGE', 'Message must be a string');
  }

  const trimmed = rawMessage.trim();
  if (trimmed.length === 0) {
    throw new MessageValidationError('EMPTY_MESSAGE', 'Message must not be empty');
  }

  if (trimmed.length > MAX_MESSAGE_LENGTH) {
    throw new MessageValidationError(
      'MESSAGE_TOO_LONG',
      `Message exceeds maximum allowed length of ${MAX_MESSAGE_LENGTH} characters`,
    );
  }

  const timestamp = (options.now ?? (() => new Date()))().toISOString();
  const normalized = normalizeLinearWhitespace(trimmed);
  const clauses = splitClauses(normalized);

  let hasCredentialRequest = false;
  for (const clause of clauses) {
    if (containsAnyPhrase(clause, DEFENSIVE_WARNING_PHRASES)) {
      continue;
    }
    if (
      containsAnyPhrase(clause, CREDENTIAL_ACTION_VERBS) &&
      containsAnyPhrase(clause, CREDENTIAL_TARGETS)
    ) {
      hasCredentialRequest = true;
      break;
    }
  }

  const hasUrgency = containsAnyPhrase(normalized, URGENCY_PHRASES);
  const hasImpersonation = containsAnyPhrase(normalized, IMPERSONATION_PHRASES);
  const hasFinancialLure = containsAnyPhrase(normalized, FINANCIAL_LURE_PHRASES);
  const hasSuspiciousLinkPattern = containsAnyPhrase(
    normalized,
    SUSPICIOUS_LINK_PHRASES,
  );

  const categories: MessageSignalCategory[] = [];
  const ruleCodes: string[] = [];
  const evidence: ThreatEvidence[] = [];

  if (hasCredentialRequest) {
    categories.push('CREDENTIAL_REQUEST');
    ruleCodes.push('MESSAGE_CREDENTIAL_REQUEST');
    evidence.push({
      source: 'message-heuristics',
      origin: 'LOCAL',
      indicatorType: 'MESSAGE_PATTERN',
      severity: 'MEDIUM',
      confidence: 'MEDIUM',
      reliability: 'MEDIUM',
      timestamp,
      explanation:
        'Message requests sensitive credentials, verification codes, or authentication secrets.',
    });
  }

  if (hasUrgency) {
    categories.push('URGENCY');
    ruleCodes.push('MESSAGE_URGENCY_COERCION');
    evidence.push({
      source: 'message-heuristics',
      origin: 'LOCAL',
      indicatorType: 'MESSAGE_PATTERN',
      severity: 'MEDIUM',
      confidence: 'MEDIUM',
      reliability: 'MEDIUM',
      timestamp,
      explanation:
        'Message uses urgency or account-suspension coercion language.',
    });
  }

  if (hasImpersonation) {
    categories.push('IMPERSONATION');
    ruleCodes.push('MESSAGE_IMPERSONATION_CLAIM');
    evidence.push({
      source: 'message-heuristics',
      origin: 'LOCAL',
      indicatorType: 'MESSAGE_PATTERN',
      severity: 'MEDIUM',
      confidence: 'MEDIUM',
      reliability: 'MEDIUM',
      timestamp,
      explanation:
        'Message claims authority or institutional support identity.',
    });
  }

  if (hasFinancialLure) {
    categories.push('FINANCIAL_LURE');
    ruleCodes.push('MESSAGE_FINANCIAL_LURE');
    evidence.push({
      source: 'message-heuristics',
      origin: 'LOCAL',
      indicatorType: 'MESSAGE_PATTERN',
      severity: 'MEDIUM',
      confidence: 'MEDIUM',
      reliability: 'MEDIUM',
      timestamp,
      explanation:
        'Message contains financial reward, refund, or payment transfer lure language.',
    });
  }

  if (hasSuspiciousLinkPattern) {
    categories.push('SUSPICIOUS_LINK_PATTERN');
    ruleCodes.push('MESSAGE_SUSPICIOUS_LINK_PATTERN');
    evidence.push({
      source: 'message-heuristics',
      origin: 'LOCAL',
      indicatorType: 'MESSAGE_PATTERN',
      severity: 'MEDIUM',
      confidence: 'MEDIUM',
      reliability: 'MEDIUM',
      timestamp,
      explanation:
        'Message contains shortened, defanged, or call-to-action phishing link patterns.',
    });
  }

  const hasCredentialCombo =
    hasCredentialRequest &&
    (hasUrgency ||
      hasImpersonation ||
      hasSuspiciousLinkPattern ||
      Boolean(options.hasExternalUrls));

  const hasMultiSignalPhishing = categories.length >= 3;

  if (hasCredentialCombo) {
    ruleCodes.push('MESSAGE_CREDENTIAL_HARVESTING_COMBO');
    evidence.push({
      source: 'message-heuristics',
      origin: 'LOCAL',
      indicatorType: 'MESSAGE_PATTERN',
      severity: 'HIGH',
      confidence: 'HIGH',
      reliability: 'HIGH',
      timestamp,
      explanation:
        'Message combines active credential harvesting with urgency, impersonation, or external link indicators.',
    });
  } else if (hasMultiSignalPhishing) {
    ruleCodes.push('MESSAGE_MULTI_SIGNAL_PHISHING');
    evidence.push({
      source: 'message-heuristics',
      origin: 'LOCAL',
      indicatorType: 'MESSAGE_PATTERN',
      severity: 'HIGH',
      confidence: 'HIGH',
      reliability: 'HIGH',
      timestamp,
      explanation:
        'Multiple independent social-engineering and phishing indicators co-occur in this message.',
    });
  }

  return {
    characterLength: trimmed.length,
    categories,
    ruleCodes,
    evidence,
  };
}
