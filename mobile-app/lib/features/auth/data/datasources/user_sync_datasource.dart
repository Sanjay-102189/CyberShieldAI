import 'package:dio/dio.dart';
import '../../../../core/errors/auth_failure.dart';
import '../../domain/entities/auth_user.dart';

/// Synchronizes a verified Firebase user with the backend MongoDB profile
/// via the idempotent `POST /api/v1/users/me` endpoint.
class UserSyncDataSource {
  const UserSyncDataSource(this._dio);

  final Dio _dio;

  Future<void> syncCurrentUser(AuthUser user) async {
    final payload = <String, dynamic>{};

    final displayName = user.displayName?.trim();
    if (displayName != null &&
        displayName.length >= 2 &&
        displayName.length <= 50) {
      payload['displayName'] = displayName;
    }

    try {
      final response = await _dio.post<Map<String, dynamic>>(
        '/api/v1/users/me',
        data: payload,
      );
      final body = response.data;
      if (body == null || body['success'] != true) {
        throw const AuthFailure(
          code: 'user-sync-failed',
          message: 'Unable to complete account setup. Please try again.',
        );
      }
    } on DioException catch (err) {
      throw _mapDioException(err);
    }
  }

  AuthFailure _mapDioException(DioException err) {
    if (err.type == DioExceptionType.connectionError) {
      return const AuthFailure(
        code: 'user-sync-connection-error',
        message:
            'Cannot reach the server (connectionError). Verify the backend is running.',
      );
    }

    if (err.type == DioExceptionType.connectionTimeout ||
        err.type == DioExceptionType.sendTimeout) {
      return AuthFailure(
        code: 'user-sync-timeout',
        message: 'Account sync timed out (${err.type.name}). Please try again.',
      );
    }

    if (err.type == DioExceptionType.receiveTimeout) {
      return const AuthFailure(
        code: 'user-sync-timeout',
        message:
            'Server response timed out (receiveTimeout). Please try again.',
      );
    }

    final statusCode = err.response?.statusCode;
    final backendCode = _extractBackendErrorCode(err.response?.data);

    switch (backendCode) {
      case 'AUTH_005':
        return const AuthFailure(
          code: 'user-disabled',
          message: 'This account has been disabled. Contact support.',
        );
      case 'AUTH_004':
        return const AuthFailure(
          code: 'email-not-verified',
          message: 'Please verify your email address before continuing.',
        );
      case 'AUTH_001':
      case 'AUTH_002':
        return const AuthFailure(
          code: 'session-expired',
          message: 'Your session has expired. Please sign in again.',
        );
      case 'USER_002':
        return const AuthFailure(
          code: 'email-already-in-use',
          message:
              'This email is already associated with another account (USER_002).',
        );
      case 'VAL_001':
        return const AuthFailure(
          code: 'user-sync-validation',
          message: 'Account profile validation failed (VAL_001).',
        );
      case 'RATE_001':
        return const AuthFailure(
          code: 'too-many-requests',
          message:
              'Too many account sync requests (RATE_001). Please wait and try again.',
        );
      case 'SRV_001':
        return AuthFailure(
          code: 'user-sync-server-error',
          message:
              'Server error during account setup (HTTP ${statusCode ?? 500}, SRV_001). Please try again.',
        );
    }

    final parts = <String>[
      if (statusCode != null) 'HTTP $statusCode',
      ?backendCode,
      if (statusCode == null && backendCode == null) err.type.name,
    ];
    final detail = parts.join(', ');

    return AuthFailure(
      code: 'user-sync-failed',
      message: 'Unable to sync your account ($detail). Please try again.',
    );
  }

  String? _extractBackendErrorCode(Object? data) {
    if (data is! Map<String, dynamic>) return null;
    final error = data['error'];
    if (error is! Map<String, dynamic>) return null;
    final code = error['code'];
    if (code is! String) return null;
    final trimmed = code.trim();
    return trimmed.isEmpty ? null : trimmed;
  }
}
