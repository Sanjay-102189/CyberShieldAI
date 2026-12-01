import 'package:dio/dio.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import '../../../../core/network/dio_client.dart';
import '../../domain/entities/scan_models.dart';
import '../../domain/repositories/scan_repository.dart';
import '../datasources/scan_remote_datasource.dart';

class ScanRepositoryImpl implements ScanRepository {
  const ScanRepositoryImpl(this._remoteDataSource);

  final ScanRemoteDataSource _remoteDataSource;

  @override
  Future<ScanResult> scanMessage({
    required String message,
    MessageChannel? channel,
    CancelToken? cancelToken,
  }) {
    return _remoteDataSource.scanMessage(
      message: message,
      channel: channel,
      cancelToken: cancelToken,
    );
  }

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
    return _remoteDataSource.scanFile(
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
  Future<PaginatedScansResult> listScans({
    int page = 1,
    int limit = 20,
    String sort = 'newest',
    ThreatVerdict? verdict,
    ScanType? scanType,
    CancelToken? cancelToken,
  }) {
    return _remoteDataSource.listScans(
      page: page,
      limit: limit,
      sort: sort,
      verdict: verdict,
      scanType: scanType,
      cancelToken: cancelToken,
    );
  }

  @override
  Future<ScanResult> getScanDetails(String scanId, {CancelToken? cancelToken}) {
    return _remoteDataSource.getScanDetails(scanId, cancelToken: cancelToken);
  }

  @override
  Future<AIExplanationResponse> explainScan(
    String scanId, {
    CancelToken? cancelToken,
  }) {
    return _remoteDataSource.explainScan(scanId, cancelToken: cancelToken);
  }
}

final scanRemoteDataSourceProvider = Provider<ScanRemoteDataSource>((ref) {
  final dio = ref.watch(dioProvider);
  return ScanRemoteDataSource(dio);
});

final scanRepositoryProvider = Provider<ScanRepository>((ref) {
  final remoteDataSource = ref.watch(scanRemoteDataSourceProvider);
  return ScanRepositoryImpl(remoteDataSource);
});
