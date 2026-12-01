import 'dart:async';
import 'package:cybershield_ai/features/scans/data/repositories/scan_repository_impl.dart';
import 'package:cybershield_ai/features/scans/domain/entities/scan_failure.dart';
import 'package:cybershield_ai/features/scans/domain/entities/scan_models.dart';
import 'package:cybershield_ai/features/scans/domain/repositories/scan_repository.dart';
import 'package:cybershield_ai/features/scans/presentation/providers/file_scan_controller.dart';
import 'package:dio/dio.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';

class _FakeFileScanRepository implements ScanRepository {
  _FakeFileScanRepository({this.onScanFile});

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

  @override
  Future<ScanResult> scanFile({
    required String fileName,
    String? filePath,
    List<int>? bytes,
    required int sizeBytes,
    bool allowHashLookup = false,
    void Function(int sent, int total)? onSendProgress,
    CancelToken? cancelToken,
  }) {
    return onScanFile!(
      fileName: fileName,
      filePath: filePath,
      bytes: bytes,
      sizeBytes: sizeBytes,
      allowHashLookup: allowHashLookup,
      onSendProgress: onSendProgress,
      cancelToken: cancelToken,
    );
  }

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
  Future<ScanResult> getScanDetails(
    String scanId, {
    CancelToken? cancelToken,
  }) => throw UnimplementedError();

  @override
  Future<AIExplanationResponse> explainScan(
    String scanId, {
    CancelToken? cancelToken,
  }) => throw UnimplementedError();
}

ScanResult _makeFileResult({bool persisted = true}) {
  return ScanResult(
    scanId: '11111111-2222-4333-8444-555555555555',
    scanType: ScanType.file,
    verdict: ThreatVerdict.inconclusive,
    assessmentLevel: AssessmentLevel.insufficientEvidence,
    fileSummary: const FileSummary(
      fileExtension: 'pdf',
      detectedMimeType: 'application/pdf',
      sizeBytes: 1024,
      staticIndicators: [],
      hashLookupPerformed: false,
    ),
    evidenceSummary: const [],
    appliedRules: const ['NO_PROVIDER_EVIDENCE'],
    explanation: 'No external reputation lookup performed.',
    providerStatus: const [],
    createdAt: DateTime.parse('2026-12-01T10:00:00.000Z'),
    persisted: persisted,
    persistenceWarning: persisted ? null : 'Not saved.',
  );
}

void main() {
  group('FileScanController', () {
    test('validates empty, oversized (>10 MB), and unsupported extensions', () {
      final container = ProviderContainer(
        overrides: [
          scanRepositoryProvider.overrideWithValue(_FakeFileScanRepository()),
        ],
      );
      addTearDown(container.dispose);

      final controller = container.read(fileScanControllerProvider.notifier);

      controller.selectFile(
        fileName: 'empty.pdf',
        bytes: const [],
        sizeBytes: 0,
      );
      expect(
        container.read(fileScanControllerProvider).validationError,
        contains('empty'),
      );

      controller.selectFile(
        fileName: 'huge.pdf',
        filePath: '/tmp/huge.pdf',
        sizeBytes: maxFileScanBytes + 1,
      );
      expect(
        container.read(fileScanControllerProvider).validationError,
        contains('10 MB'),
      );

      controller.selectFile(
        fileName: 'payload.exe',
        filePath: '/tmp/payload.exe',
        sizeBytes: 512,
      );
      expect(
        container.read(fileScanControllerProvider).validationError,
        contains('Unsupported file format'),
      );
    });

    test(
      'defaults allowHashLookup to false, tracks progress, and submits scan',
      () async {
        bool? capturedOptIn;
        final repo = _FakeFileScanRepository(
          onScanFile:
              ({
                required fileName,
                filePath,
                bytes,
                required sizeBytes,
                allowHashLookup = false,
                onSendProgress,
                cancelToken,
              }) async {
                capturedOptIn = allowHashLookup;
                onSendProgress?.call(512, 1024);
                return _makeFileResult();
              },
        );

        final container = ProviderContainer(
          overrides: [scanRepositoryProvider.overrideWithValue(repo)],
        );
        addTearDown(container.dispose);

        final sub = container.listen(fileScanControllerProvider, (_, _) {});
        addTearDown(sub.close);

        final controller = container.read(fileScanControllerProvider.notifier);
        expect(
          container.read(fileScanControllerProvider).allowHashLookup,
          isFalse,
        );

        controller.selectFile(
          fileName: 'report.pdf',
          filePath: '/tmp/report.pdf',
          sizeBytes: 1024,
        );
        final res = await controller.submitScan();
        expect(res, isNotNull);
        expect(capturedOptIn, isFalse);
        expect(container.read(fileScanControllerProvider).isLoading, isFalse);

        controller.setAllowHashLookup(true);
        await controller.submitScan();
        expect(capturedOptIn, isTrue);
      },
    );

    test('handles cancellation and ScanFailure cleanly', () async {
      final completer = Completer<ScanResult>();
      CancelToken? seenToken;
      final repo = _FakeFileScanRepository(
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
              seenToken = cancelToken;
              return completer.future;
            },
      );

      final container = ProviderContainer(
        overrides: [scanRepositoryProvider.overrideWithValue(repo)],
      );
      addTearDown(container.dispose);

      final sub = container.listen(fileScanControllerProvider, (_, _) {});
      addTearDown(sub.close);

      final controller = container.read(fileScanControllerProvider.notifier);
      controller.selectFile(
        fileName: 'report.pdf',
        filePath: '/tmp/report.pdf',
        sizeBytes: 1024,
      );

      final future = controller.submitScan();
      await Future<void>.delayed(Duration.zero);
      expect(container.read(fileScanControllerProvider).isLoading, isTrue);

      controller.cancel();
      expect(seenToken?.isCancelled, isTrue);
      expect(container.read(fileScanControllerProvider).isCancelled, isTrue);
      expect(container.read(fileScanControllerProvider).isLoading, isFalse);

      completer.complete(_makeFileResult());
      expect(await future, isNull);

      final failingRepo = _FakeFileScanRepository(
        onScanFile:
            ({
              required fileName,
              filePath,
              bytes,
              required sizeBytes,
              allowHashLookup = false,
              onSendProgress,
              cancelToken,
            }) async {
              throw const ScanFailure(
                code: 'PAYLOAD_TOO_LARGE',
                message: 'File exceeds 10 MB limit.',
                statusCode: 413,
              );
            },
      );

      final failContainer = ProviderContainer(
        overrides: [scanRepositoryProvider.overrideWithValue(failingRepo)],
      );
      addTearDown(failContainer.dispose);
      final failSub = failContainer.listen(
        fileScanControllerProvider,
        (_, _) {},
      );
      addTearDown(failSub.close);

      final failCtrl = failContainer.read(fileScanControllerProvider.notifier);
      failCtrl.selectFile(
        fileName: 'report.pdf',
        filePath: '/tmp/report.pdf',
        sizeBytes: 1024,
      );
      expect(await failCtrl.submitScan(), isNull);
      expect(
        failContainer.read(fileScanControllerProvider).failure?.code,
        'PAYLOAD_TOO_LARGE',
      );
    });
  });
}
