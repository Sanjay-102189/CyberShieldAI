import 'package:dio/dio.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import '../../data/repositories/scan_repository_impl.dart';
import '../../domain/entities/scan_failure.dart';
import '../../domain/entities/scan_models.dart';

class AIExplanationState {
  const AIExplanationState({
    this.isLoading = false,
    this.isCancelled = false,
    this.response,
    this.failure,
  });

  final bool isLoading;
  final bool isCancelled;
  final AIExplanationResponse? response;
  final ScanFailure? failure;

  AIExplanationState copyWith({
    bool? isLoading,
    bool? isCancelled,
    AIExplanationResponse? response,
    bool clearResponse = false,
    ScanFailure? failure,
    bool clearFailure = false,
  }) {
    return AIExplanationState(
      isLoading: isLoading ?? this.isLoading,
      isCancelled: isCancelled ?? this.isCancelled,
      response: clearResponse ? null : (response ?? this.response),
      failure: clearFailure ? null : (failure ?? this.failure),
    );
  }
}

class AIExplanationController
    extends AutoDisposeFamilyNotifier<AIExplanationState, String> {
  CancelToken? _activeToken;
  bool _disposed = false;
  int _requestGeneration = 0;

  @override
  AIExplanationState build(String arg) {
    _disposed = false;
    ref.onDispose(() {
      _disposed = true;
      _requestGeneration += 1;
      _activeToken?.cancel('Disposed');
      _activeToken = null;
    });
    return const AIExplanationState();
  }

  void hydrateFromPersisted(AIExplanationResponse? persisted) {
    if (_disposed ||
        persisted == null ||
        state.isLoading ||
        state.response != null) {
      return;
    }
    state = state.copyWith(
      isCancelled: false,
      response: persisted,
      clearFailure: true,
    );
  }

  void cancel() {
    if (!state.isLoading) return;
    _requestGeneration += 1;
    _activeToken?.cancel('Cancelled by user');
    _activeToken = null;
    if (!_disposed) {
      state = state.copyWith(
        isLoading: false,
        isCancelled: true,
        clearFailure: true,
      );
    }
  }

  Future<bool> explainScan() async {
    if (state.isLoading) {
      return false;
    }

    final requestId = ++_requestGeneration;
    final token = CancelToken();
    _activeToken = token;

    state = state.copyWith(
      isLoading: true,
      isCancelled: false,
      clearFailure: true,
    );

    try {
      final result = await ref
          .read(scanRepositoryProvider)
          .explainScan(arg, cancelToken: token);

      if (_disposed || requestId != _requestGeneration || token.isCancelled) {
        return false;
      }

      state = state.copyWith(
        isLoading: false,
        isCancelled: false,
        response: result,
      );
      return true;
    } on ScanFailure catch (err) {
      if (_disposed || requestId != _requestGeneration) {
        return false;
      }
      if (err.isCancelled || token.isCancelled) {
        state = state.copyWith(
          isLoading: false,
          isCancelled: true,
          clearFailure: true,
        );
        return false;
      }
      state = state.copyWith(
        isLoading: false,
        isCancelled: false,
        failure: err,
      );
      return false;
    } catch (_) {
      if (_disposed || requestId != _requestGeneration || token.isCancelled) {
        return false;
      }
      state = state.copyWith(
        isLoading: false,
        isCancelled: false,
        failure: const ScanFailure(
          code: 'UNEXPECTED_ERROR',
          message: 'Failed to generate AI explanation.',
        ),
      );
      return false;
    } finally {
      if (identical(_activeToken, token)) {
        _activeToken = null;
      }
    }
  }
}

final aiExplanationControllerProvider = NotifierProvider.autoDispose
    .family<AIExplanationController, AIExplanationState, String>(
      AIExplanationController.new,
    );
