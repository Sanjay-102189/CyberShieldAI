import 'dart:async';
import 'package:cybershield_ai/features/scans/data/repositories/scan_repository_impl.dart';
import 'package:cybershield_ai/features/scans/domain/entities/scan_failure.dart';
import 'package:cybershield_ai/features/scans/domain/entities/scan_models.dart';
import 'package:cybershield_ai/features/scans/domain/repositories/scan_repository.dart';
import 'package:cybershield_ai/features/scans/presentation/providers/message_scan_controller.dart';
import 'package:dio/dio.dart';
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

  int scanMessageCalls = 0;

  @override
  Future<ScanResult> scanMessage({
    required String message,
    MessageChannel? channel,
    CancelToken? cancelToken,
  }) {
    scanMessageCalls += 1;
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

ScanResult _makeResult({
  bool persisted = true,
  String? persistenceWarning,
  ThreatVerdict verdict = ThreatVerdict.malicious,
}) {
  return ScanResult(
    scanId: '11111111-2222-4333-8444-555555555555',
    scanType: ScanType.message,
    verdict: verdict,
    assessmentLevel: AssessmentLevel.lowCoverage,
    messageSummary: const MessageSummary(
      channel: MessageChannel.email,
      characterLength: 42,
      extractedUrlCount: 1,
      scannedUrlCount: 1,
      malformedOrBlockedUrlCount: 0,
      detectedCategories: ['URGENCY'],
    ),
    evidenceSummary: const [],
    appliedRules: const ['MESSAGE_URGENCY_COERCION'],
    explanation: 'Urgent language detected.',
    providerStatus: const [],
    createdAt: DateTime.parse('2026-11-30T15:00:00.000Z'),
    persisted: persisted,
    persistenceWarning: persistenceWarning,
  );
}

void main() {
  group('MessageScanController', () {
    test(
      'rejects empty and whitespace-only input without calling repository',
      () async {
        final repo = _FakeScanRepository();
        final container = ProviderContainer(
          overrides: [scanRepositoryProvider.overrideWithValue(repo)],
        );
        addTearDown(container.dispose);

        final sub = container.listen(messageScanControllerProvider, (_, _) {});
        addTearDown(sub.close);

        final controller = container.read(
          messageScanControllerProvider.notifier,
        );

        expect(await controller.scanMessage(''), isFalse);
        expect(
          container.read(messageScanControllerProvider).validationError,
          isNotNull,
        );

        expect(await controller.scanMessage('   \n\t  '), isFalse);
        expect(
          container.read(messageScanControllerProvider).validationError,
          isNotNull,
        );
        expect(repo.scanMessageCalls, 0);
      },
    );

    test(
      'rejects input exceeding 10,000 characters without calling repository',
      () async {
        final repo = _FakeScanRepository();
        final container = ProviderContainer(
          overrides: [scanRepositoryProvider.overrideWithValue(repo)],
        );
        addTearDown(container.dispose);

        final sub = container.listen(messageScanControllerProvider, (_, _) {});
        addTearDown(sub.close);

        final controller = container.read(
          messageScanControllerProvider.notifier,
        );
        final ok = await controller.scanMessage(
          'a' * (maxMessageScanLength + 1),
        );

        expect(ok, isFalse);
        expect(
          container.read(messageScanControllerProvider).validationError,
          contains('10000'),
        );
        expect(repo.scanMessageCalls, 0);
      },
    );

    test(
      'submits trimmed message with selected channel and exposes ScanResult',
      () async {
        MessageChannel? capturedChannel;
        String? capturedMessage;
        final repo = _FakeScanRepository(
          onScanMessage: ({required message, channel, cancelToken}) async {
            capturedMessage = message;
            capturedChannel = channel;
            return _makeResult(persisted: true);
          },
        );
        final container = ProviderContainer(
          overrides: [scanRepositoryProvider.overrideWithValue(repo)],
        );
        addTearDown(container.dispose);

        final sub = container.listen(messageScanControllerProvider, (_, _) {});
        addTearDown(sub.close);

        final controller = container.read(
          messageScanControllerProvider.notifier,
        );
        controller.setChannel(MessageChannel.email);

        final ok = await controller.scanMessage('  Urgent account alert!  ');

        expect(ok, isTrue);
        expect(capturedMessage, 'Urgent account alert!');
        expect(capturedChannel, MessageChannel.email);
        final state = container.read(messageScanControllerProvider);
        expect(state.isLoading, isFalse);
        expect(state.result?.verdict, ThreatVerdict.malicious);
        expect(state.persistenceWarning, isNull);
        expect(state.failure, isNull);
      },
    );

    test(
      'preserves ScanResult and exposes persistenceWarning separately when persisted == false',
      () async {
        final repo = _FakeScanRepository(
          onScanMessage: ({required message, channel, cancelToken}) async {
            return _makeResult(
              persisted: false,
              persistenceWarning: 'History could not be saved.',
              verdict: ThreatVerdict.inconclusive,
            );
          },
        );
        final container = ProviderContainer(
          overrides: [scanRepositoryProvider.overrideWithValue(repo)],
        );
        addTearDown(container.dispose);

        final sub = container.listen(messageScanControllerProvider, (_, _) {});
        addTearDown(sub.close);

        final ok = await container
            .read(messageScanControllerProvider.notifier)
            .scanMessage('Hello world');

        expect(ok, isTrue);
        final state = container.read(messageScanControllerProvider);
        expect(state.result?.verdict, ThreatVerdict.inconclusive);
        expect(state.result?.persisted, isFalse);
        expect(state.persistenceWarning, 'History could not be saved.');
        expect(state.failure, isNull);
      },
    );

    test('exposes typed ScanFailure on API failure', () async {
      final repo = _FakeScanRepository(
        onScanMessage: ({required message, channel, cancelToken}) async {
          throw const ScanFailure(
            code: 'RATE_001',
            message: 'Scan rate limit reached.',
            statusCode: 429,
          );
        },
      );
      final container = ProviderContainer(
        overrides: [scanRepositoryProvider.overrideWithValue(repo)],
      );
      addTearDown(container.dispose);

      final sub = container.listen(messageScanControllerProvider, (_, _) {});
      addTearDown(sub.close);

      final ok = await container
          .read(messageScanControllerProvider.notifier)
          .scanMessage('Test message');

      expect(ok, isFalse);
      final state = container.read(messageScanControllerProvider);
      expect(state.isLoading, isFalse);
      expect(state.isCancelled, isFalse);
      expect(state.failure?.code, 'RATE_001');
      expect(state.result, isNull);
    });

    test(
      'prevents duplicate submissions while a scan is in progress',
      () async {
        final completer = Completer<ScanResult>();
        final repo = _FakeScanRepository(
          onScanMessage: ({required message, channel, cancelToken}) {
            return completer.future;
          },
        );
        final container = ProviderContainer(
          overrides: [scanRepositoryProvider.overrideWithValue(repo)],
        );
        addTearDown(container.dispose);

        final sub = container.listen(messageScanControllerProvider, (_, _) {});
        addTearDown(sub.close);

        final controller = container.read(
          messageScanControllerProvider.notifier,
        );
        final first = controller.scanMessage('First message');
        final second = await controller.scanMessage('Second message');

        expect(second, isFalse);
        expect(repo.scanMessageCalls, 1);

        completer.complete(_makeResult());
        expect(await first, isTrue);
      },
    );

    test(
      'cancels in-flight scan via CancelToken and treats cancellation separately from failures',
      () async {
        final completer = Completer<ScanResult>();
        CancelToken? capturedToken;
        final repo = _FakeScanRepository(
          onScanMessage: ({required message, channel, cancelToken}) {
            capturedToken = cancelToken;
            return completer.future;
          },
        );
        final container = ProviderContainer(
          overrides: [scanRepositoryProvider.overrideWithValue(repo)],
        );
        addTearDown(container.dispose);

        final sub = container.listen(messageScanControllerProvider, (_, _) {});
        addTearDown(sub.close);

        final controller = container.read(
          messageScanControllerProvider.notifier,
        );
        final pending = controller.scanMessage('Slow message');
        expect(container.read(messageScanControllerProvider).isLoading, isTrue);

        controller.cancelScan();
        expect(capturedToken?.isCancelled, isTrue);

        // Even if a stale result resolves afterward, state stays cancelled and result stays null.
        completer.complete(_makeResult());
        expect(await pending, isFalse);

        final state = container.read(messageScanControllerProvider);
        expect(state.isLoading, isFalse);
        expect(state.isCancelled, isTrue);
        expect(state.failure, isNull);
        expect(state.result, isNull);
      },
    );

    test(
      'cancels active token and ignores late completion after provider disposal',
      () async {
        final completer = Completer<ScanResult>();
        CancelToken? capturedToken;
        final repo = _FakeScanRepository(
          onScanMessage: ({required message, channel, cancelToken}) {
            capturedToken = cancelToken;
            return completer.future;
          },
        );
        final container = ProviderContainer(
          overrides: [scanRepositoryProvider.overrideWithValue(repo)],
        );

        final sub = container.listen(messageScanControllerProvider, (_, _) {});
        final controller = container.read(
          messageScanControllerProvider.notifier,
        );
        final pending = controller.scanMessage('Message before dispose');

        sub.close();
        container.dispose();

        expect(capturedToken?.isCancelled, isTrue);
        completer.complete(_makeResult());
        expect(await pending, isFalse);
      },
    );
  });
}
