import 'package:dio/dio.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import '../../data/repositories/scan_repository_impl.dart';
import '../../domain/entities/scan_failure.dart';
import '../../domain/entities/scan_models.dart';

const int maxMessageScanLength = 10000;

class MessageScanState {
  const MessageScanState({
    this.selectedChannel = MessageChannel.sms,
    this.isLoading = false,
    this.isCancelled = false,
    this.result,
    this.persistenceWarning,
    this.failure,
    this.validationError,
  });

  final MessageChannel selectedChannel;
  final bool isLoading;
  final bool isCancelled;
  final ScanResult? result;
  final String? persistenceWarning;
  final ScanFailure? failure;
  final String? validationError;

  MessageScanState copyWith({
    MessageChannel? selectedChannel,
    bool? isLoading,
    bool? isCancelled,
    ScanResult? result,
    bool clearResult = false,
    String? persistenceWarning,
    bool clearPersistenceWarning = false,
    ScanFailure? failure,
    bool clearFailure = false,
    String? validationError,
    bool clearValidationError = false,
  }) {
    return MessageScanState(
      selectedChannel: selectedChannel ?? this.selectedChannel,
      isLoading: isLoading ?? this.isLoading,
      isCancelled: isCancelled ?? this.isCancelled,
      result: clearResult ? null : (result ?? this.result),
      persistenceWarning: clearPersistenceWarning
          ? null
          : (persistenceWarning ?? this.persistenceWarning),
      failure: clearFailure ? null : (failure ?? this.failure),
      validationError: clearValidationError
          ? null
          : (validationError ?? this.validationError),
    );
  }
}

class MessageScanController extends AutoDisposeNotifier<MessageScanState> {
  CancelToken? _activeToken;
  bool _disposed = false;
  int _requestGeneration = 0;

  @override
  MessageScanState build() {
    _disposed = false;
    ref.onDispose(() {
      _disposed = true;
      _requestGeneration += 1;
      _activeToken?.cancel('Disposed');
      _activeToken = null;
    });
    return const MessageScanState();
  }

  void setChannel(MessageChannel channel) {
    if (state.isLoading) return;
    state = state.copyWith(selectedChannel: channel);
  }

  void cancelScan() {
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

  void reset() {
    _requestGeneration += 1;
    _activeToken?.cancel('Reset');
    _activeToken = null;
    if (!_disposed) {
      state = MessageScanState(selectedChannel: state.selectedChannel);
    }
  }

  Future<bool> scanMessage(String rawMessage) async {
    if (state.isLoading) {
      return false;
    }

    final trimmed = rawMessage.trim();
    if (trimmed.isEmpty) {
      state = state.copyWith(
        validationError: 'Please enter a message to scan.',
        isCancelled: false,
        clearFailure: true,
        clearResult: true,
        clearPersistenceWarning: true,
      );
      return false;
    }

    if (trimmed.length > maxMessageScanLength) {
      state = state.copyWith(
        validationError:
            'Message cannot exceed $maxMessageScanLength characters.',
        isCancelled: false,
        clearFailure: true,
        clearResult: true,
        clearPersistenceWarning: true,
      );
      return false;
    }

    final requestId = ++_requestGeneration;
    final token = CancelToken();
    _activeToken = token;

    state = state.copyWith(
      isLoading: true,
      isCancelled: false,
      clearFailure: true,
      clearValidationError: true,
      clearResult: true,
      clearPersistenceWarning: true,
    );

    try {
      final scanResult = await ref
          .read(scanRepositoryProvider)
          .scanMessage(
            message: trimmed,
            channel: state.selectedChannel,
            cancelToken: token,
          );

      if (_disposed || requestId != _requestGeneration || token.isCancelled) {
        return false;
      }

      state = state.copyWith(
        isLoading: false,
        isCancelled: false,
        result: scanResult,
        persistenceWarning: scanResult.persisted == false
            ? scanResult.persistenceWarning
            : null,
        clearPersistenceWarning: scanResult.persisted != false,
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
          message: 'An unexpected error occurred. Please try again.',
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

final messageScanControllerProvider =
    NotifierProvider.autoDispose<MessageScanController, MessageScanState>(
      MessageScanController.new,
    );
