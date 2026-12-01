import 'package:dio/dio.dart';

/// User-safe failure mapped from CyberShield backend API or Dio network errors.
class ScanFailure implements Exception {
  const ScanFailure({
    required this.code,
    required this.message,
    this.statusCode,
    this.isCancelled = false,
  });

  final String code;
  final String message;
  final int? statusCode;
  final bool isCancelled;

  factory ScanFailure.fromDioException(DioException err) {
    if (err.type == DioExceptionType.cancel) {
      return const ScanFailure(
        code: 'CANCELLED',
        message: 'Request was cancelled.',
        isCancelled: true,
      );
    }

    if (err.type == DioExceptionType.connectionTimeout ||
        err.type == DioExceptionType.sendTimeout ||
        err.type == DioExceptionType.receiveTimeout) {
      return const ScanFailure(
        code: 'TIMEOUT',
        message: 'The request timed out. Please try again.',
      );
    }

    if (err.type == DioExceptionType.connectionError) {
      return const ScanFailure(
        code: 'NETWORK_ERROR',
        message: 'Unable to reach the server. Check your connection.',
      );
    }

    final statusCode = err.response?.statusCode;
    final data = err.response?.data;

    if (data is Map<String, dynamic>) {
      final errorMap = data['error'];
      if (errorMap is Map<String, dynamic>) {
        final code = errorMap['code'] as String? ?? 'UNKNOWN_ERROR';
        final serverMessage = errorMap['message'] as String?;
        return ScanFailure.fromBackendCode(
          code: code,
          statusCode: statusCode,
          fallbackMessage: serverMessage,
        );
      }
    }

    return ScanFailure(
      code: 'HTTP_${statusCode ?? 'ERROR'}',
      message: 'Scan request failed. Please try again.',
      statusCode: statusCode,
    );
  }

  factory ScanFailure.fromBackendCode({
    required String code,
    int? statusCode,
    String? fallbackMessage,
  }) {
    switch (code) {
      case 'AUTH_001':
      case 'AUTH_002':
        return ScanFailure(
          code: code,
          message: 'Your session has expired. Please sign in again.',
          statusCode: statusCode,
        );
      case 'AUTH_004':
        return ScanFailure(
          code: code,
          message: 'Please verify your email address before scanning.',
          statusCode: statusCode,
        );
      case 'AUTH_005':
        return ScanFailure(
          code: code,
          message: 'This account is inactive or disabled.',
          statusCode: statusCode,
        );
      case 'USER_001':
        return ScanFailure(
          code: code,
          message:
              'Your account profile is not provisioned yet. Please sign out and sign in again.',
          statusCode: statusCode,
        );
      case 'VAL_001':
        return ScanFailure(
          code: code,
          message: fallbackMessage ?? 'Please check your input and try again.',
          statusCode: statusCode,
        );
      case 'SCAN_001':
        return ScanFailure(
          code: code,
          message: fallbackMessage ?? 'The submitted URL is invalid.',
          statusCode: statusCode,
        );
      case 'SCAN_002':
        return ScanFailure(
          code: code,
          message: 'Scan not found or expired.',
          statusCode: statusCode,
        );
      case 'RATE_001':
        return ScanFailure(
          code: code,
          message:
              'Scan rate limit reached. Please wait a minute and try again.',
          statusCode: statusCode,
        );
      default:
        return ScanFailure(
          code: code,
          message: 'An unexpected server error occurred. Please try again.',
          statusCode: statusCode,
        );
    }
  }
}
