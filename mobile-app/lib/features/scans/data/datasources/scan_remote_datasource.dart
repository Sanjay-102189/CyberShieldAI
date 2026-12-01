import 'package:dio/dio.dart';
import '../../domain/entities/scan_failure.dart';
import '../../domain/entities/scan_models.dart';

/// Remote data source for CyberShield AI scan and explanation endpoints.
class ScanRemoteDataSource {
  const ScanRemoteDataSource(this._dio);

  final Dio _dio;

  Future<ScanResult> scanMessage({
    required String message,
    MessageChannel? channel,
    CancelToken? cancelToken,
  }) async {
    try {
      final response = await _dio.post<Map<String, dynamic>>(
        '/api/v1/scans/message',
        data: <String, dynamic>{
          'message': message,
          if (channel != null) 'channel': channel.value,
        },
        cancelToken: cancelToken,
      );
      return ScanResult.fromJson(_extractDataMap(response));
    } on DioException catch (err) {
      throw ScanFailure.fromDioException(err);
    } on ScanFailure {
      rethrow;
    } catch (_) {
      throw const ScanFailure(
        code: 'MALFORMED_RESPONSE',
        message: 'Received an unexpected response from the server.',
      );
    }
  }

  Future<ScanResult> scanFile({
    required String fileName,
    String? filePath,
    List<int>? bytes,
    required int sizeBytes,
    bool allowHashLookup = false,
    void Function(int sent, int total)? onSendProgress,
    CancelToken? cancelToken,
  }) async {
    try {
      final MultipartFile multipartFile;
      if (filePath != null && filePath.isNotEmpty) {
        multipartFile = await MultipartFile.fromFile(
          filePath,
          filename: fileName,
        );
      } else if (bytes != null) {
        multipartFile = MultipartFile.fromBytes(bytes, filename: fileName);
      } else {
        throw const ScanFailure(
          code: 'VAL_001',
          message: 'Please select a valid file before scanning.',
        );
      }

      final formData = FormData.fromMap(<String, dynamic>{
        'file': multipartFile,
        'allowHashLookup': allowHashLookup ? 'true' : 'false',
      });

      final response = await _dio.post<Map<String, dynamic>>(
        '/api/v1/scans/file',
        data: formData,
        onSendProgress: onSendProgress,
        cancelToken: cancelToken,
      );
      return ScanResult.fromJson(_extractDataMap(response));
    } on DioException catch (err) {
      throw ScanFailure.fromDioException(err);
    } on ScanFailure {
      rethrow;
    } catch (_) {
      throw const ScanFailure(
        code: 'MALFORMED_RESPONSE',
        message: 'Received an unexpected response from the server.',
      );
    }
  }

  Future<PaginatedScansResult> listScans({
    int page = 1,
    int limit = 20,
    String sort = 'newest',
    ThreatVerdict? verdict,
    ScanType? scanType,
    CancelToken? cancelToken,
  }) async {
    try {
      final response = await _dio.get<Map<String, dynamic>>(
        '/api/v1/scans',
        queryParameters: <String, dynamic>{
          'page': page,
          'limit': limit,
          'sort': sort,
          if (verdict != null) 'verdict': verdict.value,
          if (scanType != null) 'scanType': scanType.value,
        },
        cancelToken: cancelToken,
      );
      return PaginatedScansResult.fromJson(_extractDataMap(response));
    } on DioException catch (err) {
      throw ScanFailure.fromDioException(err);
    } on ScanFailure {
      rethrow;
    } catch (_) {
      throw const ScanFailure(
        code: 'MALFORMED_RESPONSE',
        message: 'Received an unexpected response from the server.',
      );
    }
  }

  Future<ScanResult> getScanDetails(
    String scanId, {
    CancelToken? cancelToken,
  }) async {
    try {
      final response = await _dio.get<Map<String, dynamic>>(
        '/api/v1/scans/$scanId',
        cancelToken: cancelToken,
      );
      return ScanResult.fromJson(_extractDataMap(response));
    } on DioException catch (err) {
      throw ScanFailure.fromDioException(err);
    } on ScanFailure {
      rethrow;
    } catch (_) {
      throw const ScanFailure(
        code: 'MALFORMED_RESPONSE',
        message: 'Received an unexpected response from the server.',
      );
    }
  }

  Future<AIExplanationResponse> explainScan(
    String scanId, {
    CancelToken? cancelToken,
  }) async {
    try {
      final response = await _dio.post<Map<String, dynamic>>(
        '/api/v1/scans/$scanId/explain',
        cancelToken: cancelToken,
      );
      return AIExplanationResponse.fromJson(_extractDataMap(response));
    } on DioException catch (err) {
      throw ScanFailure.fromDioException(err);
    } on ScanFailure {
      rethrow;
    } catch (_) {
      throw const ScanFailure(
        code: 'MALFORMED_RESPONSE',
        message: 'Received an unexpected response from the server.',
      );
    }
  }

  Map<String, dynamic> _extractDataMap(
    Response<Map<String, dynamic>> response,
  ) {
    final body = response.data;
    if (body == null || body['success'] != true || body['data'] is! Map) {
      throw ScanFailure(
        code: 'MALFORMED_RESPONSE',
        message: 'Received an unexpected response from the server.',
        statusCode: response.statusCode,
      );
    }
    return Map<String, dynamic>.from(body['data'] as Map);
  }
}
