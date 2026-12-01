import 'dart:async';
import 'package:cybershield_ai/features/scans/data/repositories/scan_repository_impl.dart';
import 'package:cybershield_ai/features/scans/domain/entities/scan_failure.dart';
import 'package:cybershield_ai/features/scans/domain/entities/scan_models.dart';
import 'package:cybershield_ai/features/scans/domain/repositories/scan_repository.dart';
import 'package:cybershield_ai/features/scans/presentation/providers/ai_explanation_controller.dart';
import 'package:dio/dio.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';

class _FakeScanRepository implements ScanRepository {
  _FakeScanRepository({this.onExplain});

  Future<AIExplanationResponse> Function(
    String scanId, {
    CancelToken? cancelToken,
  })?
  onExplain;
  int explainCalls = 0;

  @override
  Future<AIExplanationResponse> explainScan(
    String scanId, {
    CancelToken? cancelToken,
  }) {
    explainCalls += 1;
    final handler = onExplain;
    if (handler != null) {
      return handler(scanId, cancelToken: cancelToken);
    }
    throw UnimplementedError();
  }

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
}

AIExplanationResponse _makeExplanation({String generatedBy = 'ai'}) {
  return AIExplanationResponse(
    scanId: '11111111-2222-4333-8444-555555555555',
    verdict: ThreatVerdict.malicious,
    riskLevel: RiskLevel.high,
    generatedBy: generatedBy,
    providerName: generatedBy == 'fallback'
        ? 'deterministic-template'
        : 'gemini',
    generatedAt: DateTime.parse('2026-11-30T15:05:00.000Z'),
    explanation: const AIExplanationStructured(
      summary: 'High-risk phishing signals detected.',
      keyFindings: ['Credential harvesting combo observed.'],
      recommendedActions: ['Do not reply or open links.'],
      limitations: 'Reflects retained scan metadata only.',
    ),
  );
}

void main() {
  const scanId = '11111111-2222-4333-8444-555555555555';

  group('AIExplanationController', () {
    test(
      'loads AI explanation, prevents duplicate calls, and handles cancellation/disposal',
      () async {
        final completer = Completer<AIExplanationResponse>();
        CancelToken? capturedToken;
        final repo = _FakeScanRepository(
          onExplain: (id, {cancelToken}) {
            capturedToken = cancelToken;
            return completer.future;
          },
        );

        final container = ProviderContainer(
          overrides: [scanRepositoryProvider.overrideWithValue(repo)],
        );
        addTearDown(container.dispose);

        final sub = container.listen(
          aiExplanationControllerProvider(scanId),
          (_, _) {},
        );
        addTearDown(sub.close);

        final controller = container.read(
          aiExplanationControllerProvider(scanId).notifier,
        );

        final first = controller.explainScan();
        final second = await controller.explainScan();
        expect(second, isFalse);
        expect(repo.explainCalls, 1);

        controller.cancel();
        expect(capturedToken?.isCancelled, isTrue);

        completer.complete(_makeExplanation());
        expect(await first, isFalse);
        expect(
          container.read(aiExplanationControllerProvider(scanId)).response,
          isNull,
        );
        expect(
          container.read(aiExplanationControllerProvider(scanId)).isCancelled,
          isTrue,
        );
      },
    );

    test('exposes failure state and succeeds on retry', () async {
      var attempts = 0;
      final repo = _FakeScanRepository(
        onExplain: (id, {cancelToken}) async {
          attempts += 1;
          if (attempts == 1) {
            throw const ScanFailure(
              code: 'RATE_001',
              message: 'Explanation rate limit reached.',
              statusCode: 429,
            );
          }
          return _makeExplanation(generatedBy: 'fallback');
        },
      );

      final container = ProviderContainer(
        overrides: [scanRepositoryProvider.overrideWithValue(repo)],
      );
      addTearDown(container.dispose);

      final sub = container.listen(
        aiExplanationControllerProvider(scanId),
        (_, _) {},
      );
      addTearDown(sub.close);

      final controller = container.read(
        aiExplanationControllerProvider(scanId).notifier,
      );

      expect(await controller.explainScan(), isFalse);
      expect(
        container.read(aiExplanationControllerProvider(scanId)).failure?.code,
        'RATE_001',
      );

      expect(await controller.explainScan(), isTrue);
      final state = container.read(aiExplanationControllerProvider(scanId));
      expect(state.response?.generatedBy, 'fallback');
      expect(state.response?.providerName, 'deterministic-template');
    });

    test(
      'hydrateFromPersisted populates state once and never overwrites loading or existing response',
      () async {
        final completer = Completer<AIExplanationResponse>();
        final repo = _FakeScanRepository(
          onExplain: (_, {cancelToken}) => completer.future,
        );

        final container = ProviderContainer(
          overrides: [scanRepositoryProvider.overrideWithValue(repo)],
        );
        addTearDown(container.dispose);

        final sub = container.listen(
          aiExplanationControllerProvider(scanId),
          (_, _) {},
        );
        addTearDown(sub.close);

        final controller = container.read(
          aiExplanationControllerProvider(scanId).notifier,
        );

        // Null input is a no-op
        controller.hydrateFromPersisted(null);
        expect(
          container.read(aiExplanationControllerProvider(scanId)).response,
          isNull,
        );

        // Hydrates when idle and empty
        final persisted = _makeExplanation();
        controller.hydrateFromPersisted(persisted);
        final hydrated = container.read(
          aiExplanationControllerProvider(scanId),
        );
        expect(hydrated.response?.providerName, 'gemini');
        expect(hydrated.failure, isNull);
        expect(hydrated.isCancelled, isFalse);

        // Does not overwrite an existing response
        final groqResponse = _makeExplanation(generatedBy: 'fallback');
        controller.hydrateFromPersisted(groqResponse);
        expect(
          container
              .read(aiExplanationControllerProvider(scanId))
              .response
              ?.providerName,
          'gemini',
        );

        // Does not overwrite an active loading request on a fresh scanId
        const loadingScanId = '22222222-3333-4444-8555-666666666666';
        final loadingSub = container.listen(
          aiExplanationControllerProvider(loadingScanId),
          (_, _) {},
        );
        addTearDown(loadingSub.close);

        final loadingController = container.read(
          aiExplanationControllerProvider(loadingScanId).notifier,
        );
        final future = loadingController.explainScan();
        await Future<void>.delayed(Duration.zero);
        expect(
          container
              .read(aiExplanationControllerProvider(loadingScanId))
              .isLoading,
          isTrue,
        );

        loadingController.hydrateFromPersisted(persisted);
        expect(
          container
              .read(aiExplanationControllerProvider(loadingScanId))
              .response,
          isNull,
        );

        completer.complete(groqResponse);
        expect(await future, isTrue);
        expect(
          container
              .read(aiExplanationControllerProvider(loadingScanId))
              .response
              ?.providerName,
          'deterministic-template',
        );
      },
    );
  });
}
