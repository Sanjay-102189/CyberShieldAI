import 'package:dio/dio.dart';

/// Callback that resolves the current Firebase ID token, or `null` if signed out.
typedef IdTokenProvider = Future<String?> Function({bool forceRefresh});

/// Dio interceptor that attaches `Authorization: Bearer <Firebase ID token>`
/// to authenticated requests and retries once on `401` after forcing a token refresh.
///
/// Never logs tokens or credentials.
class AuthInterceptor extends Interceptor {
  AuthInterceptor({
    required this._getIdToken,
    required this._retryClient,
  });

  final IdTokenProvider _getIdToken;
  final Dio _retryClient;
  Future<String?>? _refreshFuture;

  static const String requiresAuthExtraKey = 'requiresAuth';
  static const String _retriedExtraKey = '_authRetried';

  @override
  Future<void> onRequest(
    RequestOptions options,
    RequestInterceptorHandler handler,
  ) async {
    final requiresAuth = options.extra[requiresAuthExtraKey] as bool? ?? true;
    if (!requiresAuth) {
      handler.next(options);
      return;
    }

    try {
      final token = await _getIdToken(forceRefresh: false);
      if (token == null || token.isEmpty) {
        handler.reject(
          DioException(
            requestOptions: options,
            type: DioExceptionType.cancel,
            error: 'Authentication required: no active session.',
          ),
        );
        return;
      }

      options.headers['Authorization'] = 'Bearer $token';
      handler.next(options);
    } catch (e) {
      handler.reject(
        DioException(
          requestOptions: options,
          type: DioExceptionType.unknown,
          error: 'Failed to obtain authentication token.',
        ),
      );
    }
  }

  @override
  Future<void> onError(
    DioException err,
    ErrorInterceptorHandler handler,
  ) async {
    final statusCode = err.response?.statusCode;
    final requiresAuth =
        err.requestOptions.extra[requiresAuthExtraKey] as bool? ?? true;
    final alreadyRetried =
        err.requestOptions.extra[_retriedExtraKey] as bool? ?? false;

    if (statusCode != 401 || !requiresAuth || alreadyRetried) {
      handler.next(err);
      return;
    }

    // Do not replay non-replayable bodies such as FormData or Streams.
    final data = err.requestOptions.data;
    if (data is FormData || data is Stream) {
      handler.next(err);
      return;
    }

    try {
      final refreshedToken = await _refreshTokenSingleFlight();
      if (refreshedToken == null || refreshedToken.isEmpty) {
        handler.next(err);
        return;
      }

      final retryOptions = err.requestOptions.copyWith(
        headers: {
          ...err.requestOptions.headers,
          'Authorization': 'Bearer $refreshedToken',
        },
        extra: {
          ...err.requestOptions.extra,
          _retriedExtraKey: true,
        },
      );

      final response = await _retryClient.fetch<dynamic>(retryOptions);
      handler.resolve(response);
    } on DioException catch (retryErr) {
      handler.next(retryErr);
    } catch (_) {
      handler.next(err);
    }
  }

  Future<String?> _refreshTokenSingleFlight() {
    final existing = _refreshFuture;
    if (existing != null) return existing;

    final future = _getIdToken(forceRefresh: true).whenComplete(() {
      _refreshFuture = null;
    });
    _refreshFuture = future;
    return future;
  }
}
