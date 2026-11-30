import type { ThreatEvidence } from './threat.types.js';
import {
  UrlValidationError,
  validateAndNormalizeUrl,
  type ValidatedUrl,
} from './urlValidator.js';

export const MAX_MESSAGE_URLS_TO_SCAN = 3;

const CANDIDATE_HTTP_URL_REGEX = /https?:\/\/[^\s<>"'`]+/gi;
const TRAILING_PUNCTUATION_CHARS = new Set([
  '.',
  ',',
  ';',
  ':',
  '!',
  '?',
  ')',
  ']',
  "'",
  '"',
]);

export interface UrlExtractorOptions {
  maxUrlsToScan?: number;
  now?: () => Date;
}

export interface ExtractedUrlResult {
  urlsToScan: ValidatedUrl[];
  totalCandidates: number;
  validUniqueCount: number;
  scannedCount: number;
  malformedOrBlockedCount: number;
  truncated: boolean;
  evidence: ThreatEvidence[];
  ruleCodes: string[];
}

function stripTrailingPunctuation(rawCandidate: string): string {
  let end = rawCandidate.length;
  while (end > 0 && TRAILING_PUNCTUATION_CHARS.has(rawCandidate[end - 1]!)) {
    end -= 1;
  }
  return rawCandidate.slice(0, end);
}

function buildUrlValidationEvidence(
  err: UrlValidationError,
  timestamp: string,
): { evidence: ThreatEvidence; ruleCode: string } {
  if (
    err.code === 'EMBEDDED_CREDENTIALS' ||
    err.code === 'SSRF_BLOCKED_DESTINATION'
  ) {
    return {
      ruleCode: 'MESSAGE_BLOCKED_OR_CREDENTIAL_URL',
      evidence: {
        source: 'message-heuristics',
        origin: 'LOCAL',
        indicatorType: 'EXTRACTED_URL',
        severity: 'MEDIUM',
        confidence: 'HIGH',
        reliability: 'HIGH',
        timestamp,
        explanation:
          err.code === 'EMBEDDED_CREDENTIALS'
            ? 'Message contains a URL with embedded credentials, which is a common phishing obfuscation technique.'
            : 'Message contains a URL targeting a local, private, or reserved network destination.',
      },
    };
  }

  return {
    ruleCode: 'MESSAGE_MALFORMED_URL',
    evidence: {
      source: 'message-heuristics',
      origin: 'LOCAL',
      indicatorType: 'EXTRACTED_URL',
      severity: 'LOW',
      confidence: 'MEDIUM',
      reliability: 'MEDIUM',
      timestamp,
      explanation:
        'Message contains a malformed or invalid HTTP/HTTPS URL that could not be validated for scanning.',
    },
  };
}

export function extractAndValidateMessageUrls(
  message: string,
  options: UrlExtractorOptions = {},
): ExtractedUrlResult {
  const maxUrlsToScan = options.maxUrlsToScan ?? MAX_MESSAGE_URLS_TO_SCAN;
  if (!Number.isInteger(maxUrlsToScan) || maxUrlsToScan < 1) {
    throw new RangeError('maxUrlsToScan must be a positive integer');
  }

  const timestamp = (options.now ?? (() => new Date()))().toISOString();
  const matches = message.match(CANDIDATE_HTTP_URL_REGEX) ?? [];

  const seenSanitizedUrls = new Set<string>();
  const urlsToScan: ValidatedUrl[] = [];
  const evidence: ThreatEvidence[] = [];
  const ruleCodeSet = new Set<string>();

  let validUniqueCount = 0;
  let malformedOrBlockedCount = 0;
  let truncated = false;

  for (const rawMatch of matches) {
    const candidate = stripTrailingPunctuation(rawMatch);
    try {
      const validated = validateAndNormalizeUrl(candidate);
      if (seenSanitizedUrls.has(validated.sanitizedUrl)) {
        continue;
      }
      seenSanitizedUrls.add(validated.sanitizedUrl);
      validUniqueCount += 1;

      if (urlsToScan.length < maxUrlsToScan) {
        urlsToScan.push(validated);
      } else {
        truncated = true;
      }
    } catch (err) {
      malformedOrBlockedCount += 1;
      if (err instanceof UrlValidationError) {
        const mapped = buildUrlValidationEvidence(err, timestamp);
        ruleCodeSet.add(mapped.ruleCode);
        evidence.push(mapped.evidence);
      }
    }
  }

  if (truncated) {
    ruleCodeSet.add('MESSAGE_URL_LIMIT_EXCEEDED');
    evidence.push({
      source: 'message-heuristics',
      origin: 'LOCAL',
      indicatorType: 'EXTRACTED_URL',
      severity: 'INFO',
      confidence: 'HIGH',
      reliability: 'HIGH',
      timestamp,
      explanation: `Message contained more than ${maxUrlsToScan} unique valid URLs; only the first ${maxUrlsToScan} were selected for scanning.`,
    });
  }

  return {
    urlsToScan,
    totalCandidates: matches.length,
    validUniqueCount,
    scannedCount: urlsToScan.length,
    malformedOrBlockedCount,
    truncated,
    evidence,
    ruleCodes: Array.from(ruleCodeSet),
  };
}
