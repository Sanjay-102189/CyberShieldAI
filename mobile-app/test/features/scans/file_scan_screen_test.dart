import 'dart:async';
import 'package:cybershield_ai/features/scans/data/repositories/scan_repository_impl.dart';
import 'package:cybershield_ai/features/scans/domain/entities/scan_models.dart';
import 'package:cybershield_ai/features/scans/domain/repositories/scan_repository.dart';
import 'package:cybershield_ai/features/scans/presentation/providers/file_scan_controller.dart';
import 'package:cybershield_ai/features/scans/presentation/screens/file_scan_screen.dart';
import 'package:dio/dio.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';

class _FakeFileScreenRepo implements ScanRepository {
  _FakeFileScreenRepo({this.onScanFile, this.onGetDetails});

  Future<ScanResult> Function({
    required String fileName,
    String? filePath,
    List<int>? bytes,
    required int sizeBytes,
    bool allowHashLookup,
    void Function(int sent, int total)? onSendProgress,
    CancelToken? cancelToken,
  })?
  onScanFile;
  Future<ScanResult> Function(String scanId, {CancelToken? cancelToken})?
  onGetDetails;

  @override
  Future<ScanResult> scanFile({
    required String fileName,
    String? filePath,
    List<int>? bytes,
    required int sizeBytes,
    bool allowHashLookup = false,
    void Function(int sent, int total)? onSendProgress,
    CancelToken? cancelToken,
  }) => onScanFile!(
    fileName: fileName,
    filePath: filePath,
    bytes: bytes,
    sizeBytes: sizeBytes,
    allowHashLookup: allowHashLookup,
    onSendProgress: onSendProgress,
    cancelToken: cancelToken,
  );

  @override
  Future<ScanResult> getScanDetails(
    String scanId, {
    CancelToken? cancelToken,
  }) => onGetDetails!(scanId, cancelToken: cancelToken);

  @override
  Future<ScanResult> scanMessage({
    required String message,
    MessageChannel? channel,
    CancelToken? cancelToken,
  }) => throw UnimplementedError();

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
  Future<AIExplanationResponse> explainScan(
    String scanId, {
    CancelToken? cancelToken,
  }) => throw UnimplementedError();
}

void main() {
  testWidgets(
    'FileScanScreen displays privacy disclosure, unchecked hash checkbox, picked file summary, upload progress/cancel, and navigates on success',
    (tester) async {
      const scanId = '11111111-2222-4333-8444-555555555555';
      final completer = Completer<ScanResult>();
      bool? lastOptIn;

      final result = ScanResult(
        scanId: scanId,
        scanType: ScanType.file,
        verdict: ThreatVerdict.inconclusive,
        assessmentLevel: AssessmentLevel.insufficientEvidence,
        fileSummary: const FileSummary(
          fileExtension: 'pdf',
          detectedMimeType: 'application/pdf',
          sizeBytes: 2048,
          staticIndicators: [],
          hashLookupPerformed: false,
        ),
        evidenceSummary: const [],
        appliedRules: const ['NO_PROVIDER_EVIDENCE'],
        explanation: 'No external reputation lookup performed.',
        providerStatus: const [],
        createdAt: DateTime.parse('2026-12-01T10:00:00.000Z'),
        persisted: true,
      );

      final repo = _FakeFileScreenRepo(
        onScanFile:
            ({
              required fileName,
              filePath,
              bytes,
              required sizeBytes,
              allowHashLookup = false,
              onSendProgress,
              cancelToken,
            }) {
              lastOptIn = allowHashLookup;
              if (!completer.isCompleted) {
                return completer.future;
              }
              return Future.value(result);
            },
        onGetDetails: (id, {cancelToken}) async => result,
      );

      await tester.pumpWidget(
        ProviderScope(
          overrides: [scanRepositoryProvider.overrideWithValue(repo)],
          child: MaterialApp(
            home: FileScanScreen(
              pickFileFn: () async => const SelectedFileItem(
                fileName: 'statement.pdf',
                filePath: '/tmp/statement.pdf',
                sizeBytes: 2048,
                extension: 'pdf',
              ),
            ),
          ),
        ),
      );

      // Privacy disclosure & unchecked checkbox by default
      expect(
        find.textContaining('never uploaded to VirusTotal'),
        findsOneWidget,
      );
      final checkbox = tester.widget<CheckboxListTile>(
        find.byKey(const Key('allow_hash_lookup_checkbox')),
      );
      expect(checkbox.value, isFalse);

      // Pick a file
      await tester.tap(find.byKey(const Key('pick_file_button')));
      await tester.pumpAndSettle();
      expect(find.text('statement.pdf'), findsOneWidget);
      expect(find.text('PDF • 2.0 KB'), findsOneWidget);

      // Submit & cancel while loading
      await tester.tap(find.byKey(const Key('submit_file_scan_button')));
      await tester.pump();
      expect(find.byKey(const Key('cancel_file_scan_button')), findsOneWidget);
      await tester.tap(find.byKey(const Key('cancel_file_scan_button')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('file_scan_cancelled')), findsOneWidget);
      expect(lastOptIn, isFalse);

      // Opt-in and complete -> navigates to ScanDetailScreen
      completer.complete(result);
      await tester.tap(find.byKey(const Key('allow_hash_lookup_checkbox')));
      await tester.pump();
      await tester.tap(find.byKey(const Key('submit_file_scan_button')));
      await tester.pumpAndSettle();

      expect(lastOptIn, isTrue);
      expect(find.text('Scan Details'), findsOneWidget);
      expect(
        find.textContaining('Format: PDF (application/pdf)'),
        findsOneWidget,
      );
    },
  );
}
