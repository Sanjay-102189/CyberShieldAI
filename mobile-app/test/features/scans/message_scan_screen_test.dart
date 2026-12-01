import 'dart:async';
import 'package:cybershield_ai/features/scans/data/repositories/scan_repository_impl.dart';
import 'package:cybershield_ai/features/scans/domain/entities/scan_failure.dart';
import 'package:cybershield_ai/features/scans/domain/entities/scan_models.dart';
import 'package:cybershield_ai/features/scans/domain/repositories/scan_repository.dart';
import 'package:cybershield_ai/features/scans/presentation/screens/message_scan_screen.dart';
import 'package:dio/dio.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';

class _FakeScanRepository implements ScanRepository {
  _FakeScanRepository({this.onScanMessage});

  Future<ScanResult> Function({
    required String message,
    MessageChannel? channel,
    CancelToken? cancelToken,
  })?
  onScanMessage;

  @override
  Future<ScanResult> scanMessage({
    required String message,
    MessageChannel? channel,
    CancelToken? cancelToken,
  }) {
    final handler = onScanMessage;
    if (handler != null) {
      return handler(
        message: message,
        channel: channel,
        cancelToken: cancelToken,
      );
    }
    throw UnimplementedError();
  }

  @override
  Future<PaginatedScansResult> listScans({
    int page = 1,
    int limit = 20,
    String sort = 'newest',
    ThreatVerdict? verdict,
    ScanType? scanType,
    CancelToken? cancelToken,
  }) => throw UnimplementedError();

  @override
  Future<ScanResult> getScanDetails(
    String scanId, {
    CancelToken? cancelToken,
  }) => throw UnimplementedError();

  @override
  Future<AIExplanationResponse> explainScan(
    String scanId, {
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

ScanResult _buildScanResult(
  ThreatVerdict verdict, {
  bool persisted = true,
  String? persistenceWarning,
}) {
  return ScanResult(
    scanId: '11111111-2222-4333-8444-555555555555',
    scanType: ScanType.message,
    verdict: verdict,
    assessmentLevel: AssessmentLevel.lowCoverage,
    messageSummary: const MessageSummary(
      channel: MessageChannel.email,
      characterLength: 32,
      extractedUrlCount: 1,
      scannedUrlCount: 1,
      malformedOrBlockedUrlCount: 0,
      detectedCategories: ['URGENCY'],
    ),
    evidenceSummary: const [],
    appliedRules: const [],
    explanation: 'Verdict explanation for ${verdict.value}.',
    providerStatus: const [],
    createdAt: DateTime.parse('2026-11-30T15:00:00.000Z'),
    persisted: persisted,
    persistenceWarning: persistenceWarning,
  );
}

Widget _wrapWithProviders(ScanRepository repo) {
  return ProviderScope(
    overrides: [scanRepositoryProvider.overrideWithValue(repo)],
    child: const MaterialApp(home: MessageScanScreen()),
  );
}

void main() {
  group('MessageScanScreen', () {
    testWidgets(
      'updates character counter, selects channel, and validates empty input',
      (tester) async {
        final repo = _FakeScanRepository();
        await tester.pumpWidget(_wrapWithProviders(repo));

        expect(find.text('0 / 10000'), findsOneWidget);

        await tester.tap(find.byKey(const Key('analyze_message_button')));
        await tester.pump();
        expect(find.text('Please enter a message to scan.'), findsOneWidget);

        await tester.tap(find.text('Email'));
        await tester.pump();

        await tester.enterText(
          find.byKey(const Key('message_scan_input')),
          'Hello',
        );
        await tester.pump();
        expect(find.text('5 / 10000'), findsOneWidget);
      },
    );

    testWidgets('shows loading indicator and cancels in-flight scan', (
      tester,
    ) async {
      final completer = Completer<ScanResult>();
      CancelToken? capturedToken;
      final repo = _FakeScanRepository(
        onScanMessage: ({required message, channel, cancelToken}) {
          capturedToken = cancelToken;
          return completer.future;
        },
      );

      await tester.pumpWidget(_wrapWithProviders(repo));
      await tester.enterText(
        find.byKey(const Key('message_scan_input')),
        'Check this message',
      );
      await tester.tap(find.byKey(const Key('analyze_message_button')));
      await tester.pump();

      expect(find.byType(LinearProgressIndicator), findsOneWidget);
      expect(find.byKey(const Key('cancel_scan_button')), findsOneWidget);

      await tester.tap(find.byKey(const Key('cancel_scan_button')));
      await tester.pump();

      expect(capturedToken?.isCancelled, isTrue);
      expect(find.text('Scan cancelled.'), findsOneWidget);
    });

    testWidgets(
      'renders SAFE, SUSPICIOUS, MALICIOUS, and INCONCLUSIVE verdicts plus persistence warning',
      (tester) async {
        ThreatVerdict nextVerdict = ThreatVerdict.safe;
        bool nextPersisted = true;
        String? nextWarning;

        final repo = _FakeScanRepository(
          onScanMessage: ({required message, channel, cancelToken}) async {
            return _buildScanResult(
              nextVerdict,
              persisted: nextPersisted,
              persistenceWarning: nextWarning,
            );
          },
        );

        await tester.pumpWidget(_wrapWithProviders(repo));
        await tester.enterText(
          find.byKey(const Key('message_scan_input')),
          'Sample message text',
        );

        for (final verdict in ThreatVerdict.values) {
          nextVerdict = verdict;
          nextPersisted = verdict != ThreatVerdict.inconclusive;
          nextWarning = nextPersisted ? null : 'History could not be saved.';

          await tester.tap(find.byKey(const Key('analyze_message_button')));
          await tester.pumpAndSettle();

          expect(find.text(verdict.value), findsOneWidget);
          expect(
            find.text('Verdict explanation for ${verdict.value}.'),
            findsOneWidget,
          );
        }

        expect(find.text('History could not be saved.'), findsOneWidget);
      },
    );

    testWidgets('displays API error banner and retries on tap', (tester) async {
      var attempts = 0;
      final repo = _FakeScanRepository(
        onScanMessage: ({required message, channel, cancelToken}) async {
          attempts += 1;
          if (attempts == 1) {
            throw const ScanFailure(
              code: 'RATE_001',
              message: 'Scan rate limit reached.',
              statusCode: 429,
            );
          }
          return _buildScanResult(ThreatVerdict.safe);
        },
      );

      await tester.pumpWidget(_wrapWithProviders(repo));
      await tester.enterText(
        find.byKey(const Key('message_scan_input')),
        'Retryable message',
      );
      await tester.tap(find.byKey(const Key('analyze_message_button')));
      await tester.pumpAndSettle();

      expect(find.text('Scan rate limit reached.'), findsOneWidget);
      await tester.tap(find.text('Retry'));
      await tester.pumpAndSettle();

      expect(attempts, 2);
      expect(find.text('SAFE'), findsOneWidget);
    });
  });
}
