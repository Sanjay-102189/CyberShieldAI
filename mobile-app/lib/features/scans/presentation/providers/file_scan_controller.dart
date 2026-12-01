import 'package:dio/dio.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import '../../data/repositories/scan_repository_impl.dart';
import '../../domain/entities/scan_failure.dart';
import '../../domain/entities/scan_models.dart';

const int maxFileScanBytes = 10 * 1024 * 1024; // 10 MB

const Set<String> supportedFileScanExtensions = {
  'pdf',
  'txt',
  'csv',
  'docx',
  'xlsx',
  'pptx',
  'png',
  'jpg',
  'jpeg',
};

class SelectedFileItem {
  const SelectedFileItem({
    required this.fileName,
    this.filePath,
    this.bytes,
    required this.sizeBytes,
    required this.extension,
  });

  final String fileName;
  final String? filePath;
  final List<int>? bytes;
  final int sizeBytes;
  final String extension;
}

class FileScanState {
  const FileScanState({
    this.selectedFile,
    this.allowHashLookup = false,
    this.isLoading = false,
    this.uploadProgress,
    this.isCancelled = false,
    this.result,
    this.persistenceWarning,
    this.failure,
    this.validationError,
  });

  final SelectedFileItem? selectedFile;
  final bool allowHashLookup;
  final bool isLoading;
  final double? uploadProgress;
  final bool isCancelled;
  final ScanResult? result;
  final String? persistenceWarning;
  final ScanFailure? failure;
  final String? validationError;

  FileScanState copyWith({
    SelectedFileItem? selectedFile,
    bool clearSelectedFile = false,
    bool? allowHashLookup,
    bool? isLoading,
    double? uploadProgress,
    bool clearUploadProgress = false,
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
    return FileScanState(
      selectedFile: clearSelectedFile
          ? null
          : (selectedFile ?? this.selectedFile),
      allowHashLookup: allowHashLookup ?? this.allowHashLookup,
      isLoading: isLoading ?? this.isLoading,
      uploadProgress: clearUploadProgress
          ? null
          : (uploadProgress ?? this.uploadProgress),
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

class FileScanController extends AutoDisposeNotifier<FileScanState> {
  CancelToken? _activeToken;
  bool _disposed = false;
  int _requestGeneration = 0;

  @override
  FileScanState build() {
    _disposed = false;
    ref.onDispose(() {
      _disposed = true;
      _requestGeneration += 1;
      _activeToken?.cancel('Disposed');
      _activeToken = null;
    });
    return const FileScanState();
  }

  static String? extractExtension(String fileName) {
    final baseName = fileName.split(RegExp(r'[\\/]')).last.trim();
    final dotIdx = baseName.lastIndexOf('.');
    if (dotIdx <= 0 || dotIdx == baseName.length - 1) {
      return null;
    }
    return baseName.substring(dotIdx + 1).toLowerCase();
  }

  void selectFile({
    required String fileName,
    String? filePath,
    List<int>? bytes,
    required int sizeBytes,
  }) {
    if (state.isLoading) return;

    if (sizeBytes <= 0) {
      state = state.copyWith(
        clearSelectedFile: true,
        clearResult: true,
        clearFailure: true,
        clearPersistenceWarning: true,
        isCancelled: false,
        validationError: 'Selected file is empty.',
      );
      return;
    }

    if (sizeBytes > maxFileScanBytes) {
      state = state.copyWith(
        clearSelectedFile: true,
        clearResult: true,
        clearFailure: true,
        clearPersistenceWarning: true,
        isCancelled: false,
        validationError: 'File exceeds the 10 MB maximum upload limit.',
      );
      return;
    }

    final ext = extractExtension(fileName);
    if (ext == null || !supportedFileScanExtensions.contains(ext)) {
      state = state.copyWith(
        clearSelectedFile: true,
        clearResult: true,
        clearFailure: true,
        clearPersistenceWarning: true,
        isCancelled: false,
        validationError:
            'Unsupported file format. Supported: PDF, TXT, CSV, DOCX, XLSX, PPTX, PNG, JPG.',
      );
      return;
    }

    if ((filePath == null || filePath.isEmpty) && bytes == null) {
      state = state.copyWith(
        clearSelectedFile: true,
        clearResult: true,
        clearFailure: true,
        clearPersistenceWarning: true,
        isCancelled: false,
        validationError: 'Unable to access the selected file.',
      );
      return;
    }

    state = state.copyWith(
      selectedFile: SelectedFileItem(
        fileName: fileName.trim(),
        filePath: filePath,
        bytes: bytes,
        sizeBytes: sizeBytes,
        extension: ext,
      ),
      clearValidationError: true,
      clearFailure: true,
      clearResult: true,
      clearPersistenceWarning: true,
      isCancelled: false,
    );
  }

  void setAllowHashLookup(bool value) {
    if (state.isLoading) return;
    state = state.copyWith(allowHashLookup: value);
  }

  void clearSelection() {
    if (state.isLoading) return;
    state = FileScanState(allowHashLookup: state.allowHashLookup);
  }

  void cancel() {
    if (!state.isLoading) return;
    _requestGeneration += 1;
    _activeToken?.cancel('Cancelled by user');
    _activeToken = null;
    if (!_disposed) {
      state = state.copyWith(
        isLoading: false,
        clearUploadProgress: true,
        isCancelled: true,
        clearFailure: true,
      );
    }
  }

  Future<ScanResult?> submitScan() async {
    if (state.isLoading) {
      return null;
    }

    final selected = state.selectedFile;
    if (selected == null) {
      state = state.copyWith(
        validationError: 'Please choose a supported file before scanning.',
        clearFailure: true,
      );
      return null;
    }

    final requestId = ++_requestGeneration;
    final token = CancelToken();
    _activeToken = token;

    state = state.copyWith(
      isLoading: true,
      uploadProgress: 0,
      isCancelled: false,
      clearFailure: true,
      clearValidationError: true,
      clearResult: true,
      clearPersistenceWarning: true,
    );

    try {
      final result = await ref
          .read(scanRepositoryProvider)
          .scanFile(
            fileName: selected.fileName,
            filePath: selected.filePath,
            bytes: selected.bytes,
            sizeBytes: selected.sizeBytes,
            allowHashLookup: state.allowHashLookup,
            onSendProgress: (sent, total) {
              if (_disposed ||
                  requestId != _requestGeneration ||
                  token.isCancelled) {
                return;
              }
              if (total > 0) {
                final progress = (sent / total).clamp(0.0, 1.0);
                state = state.copyWith(uploadProgress: progress);
              }
            },
            cancelToken: token,
          );

      if (_disposed || requestId != _requestGeneration || token.isCancelled) {
        return null;
      }

      _activeToken = null;
      state = state.copyWith(
        isLoading: false,
        clearUploadProgress: true,
        isCancelled: false,
        result: result,
        persistenceWarning: result.persistenceWarning,
      );
      return result;
    } on ScanFailure catch (err) {
      if (_disposed || requestId != _requestGeneration) {
        return null;
      }
      _activeToken = null;
      if (err.isCancelled || token.isCancelled) {
        state = state.copyWith(
          isLoading: false,
          clearUploadProgress: true,
          isCancelled: true,
          clearFailure: true,
        );
        return null;
      }
      state = state.copyWith(
        isLoading: false,
        clearUploadProgress: true,
        isCancelled: false,
        failure: err,
      );
      return null;
    } catch (_) {
      if (_disposed || requestId != _requestGeneration || token.isCancelled) {
        return null;
      }
      _activeToken = null;
      state = state.copyWith(
        isLoading: false,
        clearUploadProgress: true,
        isCancelled: false,
        failure: const ScanFailure(
          code: 'UNEXPECTED_ERROR',
          message: 'An unexpected error occurred while scanning this file.',
        ),
      );
      return null;
    }
  }
}

final fileScanControllerProvider =
    AutoDisposeNotifierProvider<FileScanController, FileScanState>(
      FileScanController.new,
    );
