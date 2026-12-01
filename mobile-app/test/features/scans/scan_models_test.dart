import 'package:cybershield_ai/features/scans/domain/entities/scan_models.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('Scan models JSON deserialization', () {
    test('parses MESSAGE ScanResult with null target and messageSummary', () {
      final result = ScanResult.fromJson({
        'scanId': '11111111-2222-4333-8444-555555555555',
        'scanType': 'MESSAGE',
        'verdict': 'MALICIOUS',
        'assessmentLevel': 'LOW_COVERAGE',
        'messageSummary': {
          'channel': 'sms',
          'characterLength': 142,
          'extractedUrlCount': 1,
          'scannedUrlCount': 1,
          'malformedOrBlockedUrlCount': 0,
          'detectedCategories': ['URGENCY', 'CREDENTIAL_REQUEST'],
        },
        'evidenceSummary': [
          {
            'source': 'message-heuristics',
            'origin': 'LOCAL',
            'indicatorType': 'MESSAGE_PATTERN',
            'severity': 'HIGH',
            'confidence': 'HIGH',
            'reliability': 'HIGH',
            'timestamp': '2026-11-30T15:00:00.000Z',
            'explanation': 'Message combines credential request with urgency.',
          },
        ],
        'appliedRules': ['MESSAGE_CREDENTIAL_HARVESTING_COMBO'],
        'explanation': 'Malicious phishing message.',
        'providerStatus': [
          {
            'providerName': 'virustotal',
            'available': true,
            'queryStatus': 'COMPLETED',
            'errorCategory': 'NONE',
          },
        ],
        'createdAt': '2026-11-30T15:00:00.000Z',
        'persisted': true,
        'expiresAt': '2027-02-28T15:00:00.000Z',
      });

      expect(result.scanType, ScanType.message);
      expect(result.verdict, ThreatVerdict.malicious);
      expect(result.assessmentLevel, AssessmentLevel.lowCoverage);
      expect(result.target, isNull);
      expect(result.messageSummary?.channel, MessageChannel.sms);
      expect(result.messageSummary?.detectedCategories, [
        'URGENCY',
        'CREDENTIAL_REQUEST',
      ]);
      expect(result.evidenceSummary.single.indicatorValue, isNull);
      expect(result.persisted, isTrue);
    });

    test('parses URL ScanResult and persistenceWarning on 200', () {
      final result = ScanResult.fromJson({
        'scanId': '22222222-2222-4333-8444-555555555555',
        'scanType': 'URL',
        'verdict': 'SAFE',
        'assessmentLevel': 'HIGH_COVERAGE',
        'target': {
          'sanitizedUrl': 'https://example.com/',
          'hostname': 'example.com',
          'originalScheme': 'https',
          'port': '',
          'isIpLiteral': false,
          'redactedQueryParams': ['token'],
        },
        'evidenceSummary': const [],
        'appliedRules': ['SAFE_MINIMUM_EVIDENCE_MET'],
        'explanation': 'No detections.',
        'providerStatus': const [],
        'createdAt': '2026-11-30T15:00:00.000Z',
        'persisted': false,
        'persistenceWarning': 'Scan completed, but history could not be saved.',
      });

      expect(result.scanType, ScanType.url);
      expect(result.messageSummary, isNull);
      expect(result.target?.hostname, 'example.com');
      expect(result.target?.redactedQueryParams, ['token']);
      expect(result.persisted, isFalse);
      expect(result.persistenceWarning, isNotNull);
    });

    test('parses PaginatedScansResult and AIExplanationResponse', () {
      final history = PaginatedScansResult.fromJson({
        'items': [
          {
            'scanId': '11111111-2222-4333-8444-555555555555',
            'scanType': 'MESSAGE',
            'verdict': 'INCONCLUSIVE',
            'assessmentLevel': 'INSUFFICIENT_EVIDENCE',
            'messageSummary': {
              'channel': 'other',
              'characterLength': 25,
              'extractedUrlCount': 0,
              'scannedUrlCount': 0,
              'malformedOrBlockedUrlCount': 0,
              'detectedCategories': const [],
            },
            'evidenceCount': 0,
            'createdAt': '2026-11-30T15:00:00.000Z',
            'expiresAt': '2027-02-28T15:00:00.000Z',
          },
        ],
        'pagination': {
          'page': 1,
          'limit': 20,
          'totalItems': 1,
          'totalPages': 1,
          'hasNextPage': false,
          'hasPreviousPage': false,
        },
      });

      expect(history.items.single.scanType, ScanType.message);
      expect(history.pagination.totalItems, 1);

      final ai = AIExplanationResponse.fromJson({
        'scanId': '11111111-2222-4333-8444-555555555555',
        'verdict': 'MALICIOUS',
        'riskLevel': 'HIGH',
        'generatedBy': 'ai',
        'providerName': 'gemini',
        'generatedAt': '2026-11-30T15:01:00.000Z',
        'explanation': {
          'summary': 'Phishing indicators were detected.',
          'keyFindings': ['Credential harvesting detected.'],
          'recommendedActions': ['Do not reply or open links.'],
          'limitations': 'Summary reflects retained metadata only.',
        },
      });

      expect(ai.riskLevel, RiskLevel.high);
      expect(ai.generatedBy, 'ai');
      expect(ai.providerName, 'gemini');
      expect(ai.explanation.keyFindings, ['Credential harvesting detected.']);
    });

    test(
      'parses optional aiExplanation on ScanResult when present, null, or omitted',
      () {
        final baseDetailJson = {
          'scanId': '11111111-2222-4333-8444-555555555555',
          'scanType': 'URL',
          'verdict': 'MALICIOUS',
          'assessmentLevel': 'HIGH_COVERAGE',
          'evidenceSummary': <dynamic>[],
          'appliedRules': ['STRONG_MALICIOUS_EVIDENCE'],
          'explanation': 'Deterministic malicious summary.',
          'providerStatus': <dynamic>[],
          'createdAt': '2026-11-30T15:00:00.000Z',
        };

        final withoutAi = ScanResult.fromJson(baseDetailJson);
        expect(withoutAi.aiExplanation, isNull);

        final withNullAi = ScanResult.fromJson({
          ...baseDetailJson,
          'aiExplanation': null,
        });
        expect(withNullAi.aiExplanation, isNull);

        final withAi = ScanResult.fromJson({
          ...baseDetailJson,
          'aiExplanation': {
            'scanId': '11111111-2222-4333-8444-555555555555',
            'verdict': 'MALICIOUS',
            'riskLevel': 'HIGH',
            'generatedBy': 'ai',
            'providerName': 'gemini',
            'generatedAt': '2026-11-30T15:01:00.000Z',
            'explanation': {
              'summary': 'Gemini detected phishing patterns.',
              'keyFindings': ['Credential harvesting detected.'],
              'recommendedActions': ['Do not open the link.'],
              'limitations': 'Summary reflects retained telemetry only.',
            },
          },
        });
        expect(withAi.aiExplanation, isNotNull);
        expect(withAi.aiExplanation!.providerName, 'gemini');
        expect(withAi.aiExplanation!.riskLevel, RiskLevel.high);
      },
    );

    test('parses FILE ScanResult and ScanHistoryItem with fileSummary', () {
      final fileScanJson = {
        'scanId': '22222222-3333-4444-8555-666666666666',
        'scanType': 'FILE',
        'verdict': 'SUSPICIOUS',
        'assessmentLevel': 'INSUFFICIENT_EVIDENCE',
        'fileSummary': {
          'fileExtension': 'pdf',
          'detectedMimeType': 'application/pdf',
          'sizeBytes': 4096,
          'staticIndicators': ['PDF_JAVASCRIPT'],
          'hashLookupPerformed': false,
        },
        'evidenceSummary': <dynamic>[],
        'appliedRules': ['SUSPICIOUS_INDICATORS_PRESENT'],
        'explanation': 'Suspicious PDF indicators detected.',
        'providerStatus': <dynamic>[],
        'createdAt': '2026-12-01T10:00:00.000Z',
        'persisted': true,
      };

      final result = ScanResult.fromJson(fileScanJson);
      expect(result.scanType, ScanType.file);
      expect(result.target, isNull);
      expect(result.messageSummary, isNull);
      expect(result.fileSummary, isNotNull);
      expect(result.fileSummary!.fileExtension, 'pdf');
      expect(result.fileSummary!.detectedMimeType, 'application/pdf');
      expect(result.fileSummary!.sizeBytes, 4096);
      expect(result.fileSummary!.staticIndicators, ['PDF_JAVASCRIPT']);
      expect(result.fileSummary!.hashLookupPerformed, isFalse);

      final historyItem = ScanHistoryItem.fromJson({
        'scanId': '22222222-3333-4444-8555-666666666666',
        'scanType': 'FILE',
        'verdict': 'SUSPICIOUS',
        'assessmentLevel': 'INSUFFICIENT_EVIDENCE',
        'fileSummary': {
          'fileExtension': 'pdf',
          'detectedMimeType': 'application/pdf',
          'sizeBytes': 4096,
          'staticIndicators': ['PDF_JAVASCRIPT'],
          'hashLookupPerformed': false,
        },
        'evidenceCount': 1,
        'createdAt': '2026-12-01T10:00:00.000Z',
        'expiresAt': '2027-03-01T10:00:00.000Z',
      });
      expect(historyItem.scanType, ScanType.file);
      expect(historyItem.fileSummary?.fileExtension, 'pdf');
    });
  });
}
