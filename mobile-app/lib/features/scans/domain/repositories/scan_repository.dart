import 'package:dio/dio.dart';
import '../entities/scan_models.dart';

/// Contract for CyberShield AI scan submission, history, detail, and AI explanation.
abstract class ScanRepository {
  Future<ScanResult> scanMessage({
    required String message,
    MessageChannel? channel,
    CancelToken? cancelToken,
  });

  Future<ScanResult> scanFile({
    required String fileName,
    String? filePath,
    List<int>? bytes,
    required int sizeBytes,
    bool allowHashLookup = false,
    void Function(int sent, int total)? onSendProgress,
    CancelToken? cancelToken,
  });

  Future<PaginatedScansResult> listScans({
    int page = 1,
    int limit = 20,
    String sort = 'newest',
    ThreatVerdict? verdict,
    ScanType? scanType,
    CancelToken? cancelToken,
  });

  Future<ScanResult> getScanDetails(String scanId, {CancelToken? cancelToken});

  Future<AIExplanationResponse> explainScan(
    String scanId, {
    CancelToken? cancelToken,
  });
}
