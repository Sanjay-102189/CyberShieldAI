import 'package:cybershield_ai/features/scans/data/repositories/scan_repository_impl.dart';
import 'package:cybershield_ai/features/scans/domain/entities/scan_failure.dart';
import 'package:cybershield_ai/features/scans/domain/entities/scan_models.dart';
import 'package:cybershield_ai/features/scans/domain/repositories/scan_repository.dart';
import 'package:cybershield_ai/features/scans/presentation/screens/scan_detail_screen.dart';
import 'package:cybershield_ai/features/scans/presentation/screens/scan_history_screen.dart';
import 'package:dio/dio.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';

class _FakeScanRepository implements ScanRepository {
  _FakeScanRepository({this.onGetDetails, this.onListScans, this.onExplain});

  Future<ScanResult> Function(String scanId, {CancelToken? cancelToken})?
  onGetDetails;
  Future<PaginatedScansResult> Function({
    int page,
    int limit,
    String sort,
    ThreatVerdict? verdict,
    ScanType? scanType,
    CancelToken? cancelToken,
  })?
  onListScans;
  Future<AIExplanationResponse> Function(
    String scanId, {
    CancelToken? cancelToken,
  })?
  onExplain;

  @override
  Future<ScanResult> getScanDetails(
    String scanId, {
    CancelToken? cancelToken,
  }) => onGetDetails!(scanId, cancelToken: cancelToken);

  @override
  Future<PaginatedScansResult> listScans({
    int page = 1,
    int limit = 20,
    String sort = 'newest',
    ThreatVerdict? verdict,
    ScanType? scanType,
    CancelToken? cancelToken,
  }) => onListScans!(
    page: page,
    limit: limit,
    sort: sort,
    verdict: verdict,
    scanType: scanType,
    cancelToken: cancelToken,
  );

  @override
  Future<AIExplanationResponse> explainScan(
    String scanId, {
    CancelToken? cancelToken,
  }) => onExplain!(scanId, cancelToken: cancelToken);

  @override
  Future<ScanResult> scanMessage({
    required String message,
    MessageChannel? channel,
    CancelToken? cancelToken,
  }) => throw UnimplementedError();

  @override
  Future<ScanResult> scanFile({
    required String fileName,
    String? filePath,
    List<int>? bytes,
    required int sizeBytes,
    bool allowHashLookup = false,
    void Function(int sent, int total)? onSendProgress,
    CancelToken? cancelToken,
  }) => throw UnimplementedError();
}

void main() {
  const scanId = '11111111-2222-4333-8444-555555555555';

  group('ScanDetailScreen & AIExplanationCard', () {
    testWidgets(
      'renders MESSAGE scan with expired evidence and loads on-demand AI fallback explanation',
      (tester) async {
        final repo = _FakeScanRepository(
          onGetDetails: (id, {cancelToken}) async => ScanResult(
            scanId: id,
            scanType: ScanType.message,
            verdict: ThreatVerdict.malicious,
            assessmentLevel: AssessmentLevel.lowCoverage,
            messageSummary: const MessageSummary(
              channel: MessageChannel.sms,
              characterLength: 140,
              extractedUrlCount: 1,
              scannedUrlCount: 1,
              malformedOrBlockedUrlCount: 0,
              detectedCategories: ['URGENCY', 'CREDENTIAL_REQUEST'],
            ),
            evidenceSummary: const [],
            appliedRules: const ['MESSAGE_CREDENTIAL_HARVESTING_COMBO'],
            explanation: 'Message was classified as MALICIOUS.',
            providerStatus: const [
              ProviderStatusSummary(
                providerName: 'virustotal',
                available: true,
                queryStatus: 'COMPLETED',
                errorCategory: 'NONE',
              ),
            ],
            createdAt: DateTime.parse('2026-11-30T15:00:00.000Z'),
            evidenceAvailable: false,
            evidenceRetentionExpired: true,
          ),
          onExplain: (id, {cancelToken}) async => AIExplanationResponse(
            scanId: id,
            verdict: ThreatVerdict.malicious,
            riskLevel: RiskLevel.high,
            generatedBy: 'fallback',
            providerName: 'deterministic-template',
            generatedAt: DateTime.parse('2026-11-30T15:05:00.000Z'),
            explanation: const AIExplanationStructured(
              summary: 'This message is classified as MALICIOUS.',
              keyFindings: ['Detailed evidence has expired.'],
              recommendedActions: ['Do not open links or share credentials.'],
              limitations: 'Detailed evidence has expired.',
            ),
          ),
        );

        await tester.pumpWidget(
          ProviderScope(
            overrides: [scanRepositoryProvider.overrideWithValue(repo)],
            child: const MaterialApp(home: ScanDetailScreen(scanId: scanId)),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.text('MESSAGE'), findsOneWidget);
        expect(find.text('MALICIOUS'), findsOneWidget);
        expect(
          find.textContaining(
            'Detailed evidence has expired (30-day retention window)',
          ),
          findsOneWidget,
        );
        expect(find.text('virustotal: COMPLETED'), findsOneWidget);

        await tester.tap(find.byKey(const Key('explain_scan_button')));
        await tester.pumpAndSettle();

        expect(find.text('Fallback (deterministic-template)'), findsOneWidget);
        expect(find.text('Risk: HIGH'), findsNWidgets(2));
        expect(
          find.text('This message is classified as MALICIOUS.'),
          findsOneWidget,
        );
      },
    );

    testWidgets('renders URL scan target safely', (tester) async {
      final repo = _FakeScanRepository(
        onGetDetails: (id, {cancelToken}) async => ScanResult(
          scanId: id,
          scanType: ScanType.url,
          verdict: ThreatVerdict.safe,
          assessmentLevel: AssessmentLevel.highCoverage,
          target: const SanitizedScanTarget(
            sanitizedUrl: 'https://example.com/?token=%5BREDACTED%5D',
            hostname: 'example.com',
            originalScheme: 'https',
            port: '',
            isIpLiteral: false,
            redactedQueryParams: ['token'],
          ),
          evidenceSummary: const [],
          appliedRules: const ['SAFE_MINIMUM_EVIDENCE_MET'],
          explanation: 'No malicious detections.',
          providerStatus: const [],
          createdAt: DateTime.parse('2026-11-30T15:00:00.000Z'),
          evidenceAvailable: true,
          evidenceRetentionExpired: false,
        ),
      );

      await tester.pumpWidget(
        ProviderScope(
          overrides: [scanRepositoryProvider.overrideWithValue(repo)],
          child: const MaterialApp(home: ScanDetailScreen(scanId: scanId)),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('URL'), findsOneWidget);
      expect(find.text('Host: example.com'), findsOneWidget);
      expect(find.text('No detailed evidence recorded.'), findsOneWidget);
    });
  });

  group('ScanHistoryScreen', () {
    testWidgets(
      'handles empty state, error retry, pagination, and opens detail screen on tap',
      (tester) async {
        var mode = 'error';
        final repo = _FakeScanRepository(
          onListScans:
              ({
                page = 1,
                limit = 20,
                sort = 'newest',
                verdict,
                scanType,
                cancelToken,
              }) async {
                if (mode == 'error') {
                  throw const ScanFailure(
                    code: 'NETWORK_ERROR',
                    message: 'Unable to reach the server.',
                  );
                }
                if (mode == 'empty') {
                  return const PaginatedScansResult(
                    items: [],
                    pagination: ScanPagination(
                      page: 1,
                      limit: 20,
                      totalItems: 0,
                      totalPages: 1,
                      hasNextPage: false,
                      hasPreviousPage: false,
                    ),
                  );
                }
                return PaginatedScansResult(
                  items: [
                    ScanHistoryItem(
                      scanId: scanId,
                      scanType: ScanType.message,
                      verdict: ThreatVerdict.suspicious,
                      assessmentLevel: AssessmentLevel.lowCoverage,
                      messageSummary: const MessageSummary(
                        channel: MessageChannel.chat,
                        characterLength: 64,
                        extractedUrlCount: 0,
                        scannedUrlCount: 0,
                        malformedOrBlockedUrlCount: 0,
                        detectedCategories: ['URGENCY'],
                      ),
                      evidenceCount: 1,
                      createdAt: DateTime.parse('2026-11-30T15:00:00.000Z'),
                      expiresAt: DateTime.parse('2027-02-28T15:00:00.000Z'),
                    ),
                  ],
                  pagination: ScanPagination(
                    page: page,
                    limit: 20,
                    totalItems: 2,
                    totalPages: 2,
                    hasNextPage: page == 1,
                    hasPreviousPage: page == 2,
                  ),
                );
              },
          onGetDetails: (id, {cancelToken}) async => ScanResult(
            scanId: id,
            scanType: ScanType.message,
            verdict: ThreatVerdict.suspicious,
            assessmentLevel: AssessmentLevel.lowCoverage,
            messageSummary: const MessageSummary(
              channel: MessageChannel.chat,
              characterLength: 64,
              extractedUrlCount: 0,
              scannedUrlCount: 0,
              malformedOrBlockedUrlCount: 0,
              detectedCategories: ['URGENCY'],
            ),
            evidenceSummary: const [],
            appliedRules: const [],
            explanation: 'Suspicious urgency.',
            providerStatus: const [],
            createdAt: DateTime.parse('2026-11-30T15:00:00.000Z'),
            evidenceAvailable: true,
            evidenceRetentionExpired: false,
          ),
        );

        await tester.pumpWidget(
          ProviderScope(
            overrides: [scanRepositoryProvider.overrideWithValue(repo)],
            child: const MaterialApp(home: ScanHistoryScreen()),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.text('Unable to reach the server.'), findsOneWidget);

        mode = 'empty';
        await tester.tap(find.text('Retry'));
        await tester.pumpAndSettle();
        expect(find.text('No scans recorded yet.'), findsOneWidget);

        mode = 'data';
        await tester.pumpWidget(
          ProviderScope(
            key: UniqueKey(),
            overrides: [scanRepositoryProvider.overrideWithValue(repo)],
            child: const MaterialApp(home: ScanHistoryScreen()),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.text('MESSAGE • SUSPICIOUS'), findsOneWidget);
        expect(find.text('Page 1 of 2'), findsOneWidget);

        await tester.tap(find.byKey(const Key('history_next_button')));
        await tester.pumpAndSettle();
        expect(find.text('Page 2 of 2'), findsOneWidget);

        await tester.tap(find.text('MESSAGE • SUSPICIOUS'));
        await tester.pumpAndSettle();
        expect(find.text('Scan Details'), findsOneWidget);
        expect(find.text('Suspicious urgency.'), findsOneWidget);
      },
    );

    testWidgets(
      'ScanDetailScreen renders persisted aiExplanation immediately without Explain with AI button, and keeps button when absent',
      (tester) async {
        const persistedScanId = '33333333-4444-4555-8666-777777777777';
        const unpersistedScanId = '44444444-5555-4666-8777-888888888888';
        var explainCallCount = 0;

        final persistedAi = AIExplanationResponse(
          scanId: persistedScanId,
          verdict: ThreatVerdict.malicious,
          riskLevel: RiskLevel.high,
          generatedBy: 'ai',
          providerName: 'gemini',
          generatedAt: DateTime.parse('2026-12-01T10:00:00.000Z'),
          explanation: const AIExplanationStructured(
            summary: 'Persisted Gemini explanation for phishing scan.',
            keyFindings: ['Credential harvesting indicators detected.'],
            recommendedActions: ['Avoid clicking the link.'],
            limitations: 'Based on retained telemetry.',
          ),
        );

        final repo = _FakeScanRepository(
          onGetDetails: (id, {cancelToken}) async => ScanResult(
            scanId: id,
            scanType: ScanType.url,
            verdict: ThreatVerdict.malicious,
            assessmentLevel: AssessmentLevel.highCoverage,
            evidenceSummary: const [],
            appliedRules: const ['STRONG_MALICIOUS_EVIDENCE'],
            explanation: 'Deterministic malicious summary.',
            providerStatus: const [],
            createdAt: DateTime.parse('2026-11-30T15:00:00.000Z'),
            evidenceAvailable: true,
            evidenceRetentionExpired: false,
            aiExplanation: id == persistedScanId ? persistedAi : null,
          ),
          onExplain: (id, {cancelToken}) async {
            explainCallCount += 1;
            return persistedAi;
          },
        );

        // 1. Scan with persisted aiExplanation shows explanation immediately without Explain button
        await tester.pumpWidget(
          ProviderScope(
            overrides: [scanRepositoryProvider.overrideWithValue(repo)],
            child: const MaterialApp(
              home: ScanDetailScreen(scanId: persistedScanId),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(
          find.text('Persisted Gemini explanation for phishing scan.'),
          findsOneWidget,
        );
        expect(find.text('Provider: gemini'), findsOneWidget);
        expect(find.byKey(const Key('explain_scan_button')), findsNothing);
        expect(explainCallCount, 0);

        // 2. Older scan without aiExplanation still shows Explain with AI button
        await tester.pumpWidget(
          ProviderScope(
            key: UniqueKey(),
            overrides: [scanRepositoryProvider.overrideWithValue(repo)],
            child: const MaterialApp(
              home: ScanDetailScreen(scanId: unpersistedScanId),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('explain_scan_button')), findsOneWidget);
        expect(find.text('Explain with AI'), findsOneWidget);
        expect(
          find.text('Persisted Gemini explanation for phishing scan.'),
          findsNothing,
        );
      },
    );
  });
}
