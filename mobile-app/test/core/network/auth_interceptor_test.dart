import 'dart:convert';
import 'dart:typed_data';
import 'package:dio/dio.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:cybershield_ai/core/network/auth_interceptor.dart';

class _FakeHttpClientAdapter implements HttpClientAdapter {
  _FakeHttpClientAdapter(this.onFetch);

  final Future<ResponseBody> Function(RequestOptions options) onFetch;

  @override
  Future<ResponseBody> fetch(
    RequestOptions options,
    Stream<Uint8List>? requestStream,
    Future<void>? cancelFuture,
  ) => onFetch(options);

  @override
  void close({bool force = false}) {}
}

ResponseBody _jsonBody(Map<String, dynamic> data, int statusCode) {
  return ResponseBody.fromString(
    jsonEncode(data),
    statusCode,
    headers: {
      Headers.contentTypeHeader: [Headers.jsonContentType],
    },
  );
}

void main() {
  group('AuthInterceptor', () {
    test('attaches Bearer token when session is present', () async {
      String? capturedAuthHeader;
      final adapter = _FakeHttpClientAdapter((options) async {
        capturedAuthHeader = options.headers['Authorization'] as String?;
        return _jsonBody({'ok': true}, 200);
      });

      final dio = Dio(BaseOptions(baseUrl: 'https://api.example.com'))
        ..httpClientAdapter = adapter;
      final retryDio = Dio(BaseOptions(baseUrl: 'https://api.example.com'))
        ..httpClientAdapter = adapter;

      dio.interceptors.add(
        AuthInterceptor(
          getIdToken: ({bool forceRefresh = false}) async => 'token-123',
          retryClient: retryDio,
        ),
      );

      final response = await dio.get<Map<String, dynamic>>('/users/me');
      expect(response.statusCode, 200);
      expect(capturedAuthHeader, 'Bearer token-123');
    });

    test(
      'rejects authenticated request safely when session is missing',
      () async {
        final adapter = _FakeHttpClientAdapter(
          (_) async => _jsonBody({'ok': true}, 200),
        );
        final dio = Dio(BaseOptions(baseUrl: 'https://api.example.com'))
          ..httpClientAdapter = adapter;
        final retryDio = Dio(BaseOptions(baseUrl: 'https://api.example.com'))
          ..httpClientAdapter = adapter;

        dio.interceptors.add(
          AuthInterceptor(
            getIdToken: ({bool forceRefresh = false}) async => null,
            retryClient: retryDio,
          ),
        );

        await expectLater(
          () => dio.get<dynamic>('/users/me'),
          throwsA(isA<DioException>()),
        );
      },
    );

    test('refreshes token and retries once on 401', () async {
      int callCount = 0;
      final authHeaders = <String?>[];
      final adapter = _FakeHttpClientAdapter((options) async {
        callCount++;
        authHeaders.add(options.headers['Authorization'] as String?);
        if (callCount == 1) {
          return _jsonBody({'error': 'expired'}, 401);
        }
        return _jsonBody({'ok': true}, 200);
      });

      final dio = Dio(BaseOptions(baseUrl: 'https://api.example.com'))
        ..httpClientAdapter = adapter;
      final retryDio = Dio(BaseOptions(baseUrl: 'https://api.example.com'))
        ..httpClientAdapter = adapter;

      dio.interceptors.add(
        AuthInterceptor(
          getIdToken: ({bool forceRefresh = false}) async =>
              forceRefresh ? 'fresh-token' : 'stale-token',
          retryClient: retryDio,
        ),
      );

      final response = await dio.get<Map<String, dynamic>>('/users/me');
      expect(response.statusCode, 200);
      expect(callCount, 2);
      expect(authHeaders, ['Bearer stale-token', 'Bearer fresh-token']);
    });

    test('does not loop when token refresh fails on 401', () async {
      int callCount = 0;
      final adapter = _FakeHttpClientAdapter((options) async {
        callCount++;
        return _jsonBody({'error': 'unauthorized'}, 401);
      });

      final dio = Dio(BaseOptions(baseUrl: 'https://api.example.com'))
        ..httpClientAdapter = adapter;
      final retryDio = Dio(BaseOptions(baseUrl: 'https://api.example.com'))
        ..httpClientAdapter = adapter;

      dio.interceptors.add(
        AuthInterceptor(
          getIdToken: ({bool forceRefresh = false}) async {
            if (forceRefresh) throw Exception('refresh failed');
            return 'stale-token';
          },
          retryClient: retryDio,
        ),
      );

      await expectLater(
        () => dio.get<dynamic>('/users/me'),
        throwsA(isA<DioException>()),
      );
      expect(callCount, 1);
    });

    test(
      'public requests with requiresAuth: false do not receive Authorization header',
      () async {
        String? capturedAuthHeader;
        final adapter = _FakeHttpClientAdapter((options) async {
          capturedAuthHeader = options.headers['Authorization'] as String?;
          return _jsonBody({'status': 'ok'}, 200);
        });

        final dio = Dio(BaseOptions(baseUrl: 'https://api.example.com'))
          ..httpClientAdapter = adapter;
        final retryDio = Dio(BaseOptions(baseUrl: 'https://api.example.com'))
          ..httpClientAdapter = adapter;

        dio.interceptors.add(
          AuthInterceptor(
            getIdToken: ({bool forceRefresh = false}) async => 'secret-token',
            retryClient: retryDio,
          ),
        );

        final response = await dio.get<Map<String, dynamic>>(
          '/health',
          options: Options(
            extra: {AuthInterceptor.requiresAuthExtraKey: false},
          ),
        );
        expect(response.statusCode, 200);
        expect(capturedAuthHeader, isNull);
      },
    );

    test(
      'concurrent 401 responses share a single token refresh call',
      () async {
        int refreshCalls = 0;
        final adapter = _FakeHttpClientAdapter((options) async {
          final auth = options.headers['Authorization'] as String?;
          if (auth == 'Bearer stale-token') {
            return _jsonBody({'error': 'expired'}, 401);
          }
          return _jsonBody({'ok': true}, 200);
        });

        final dio = Dio(BaseOptions(baseUrl: 'https://api.example.com'))
          ..httpClientAdapter = adapter;
        final retryDio = Dio(BaseOptions(baseUrl: 'https://api.example.com'))
          ..httpClientAdapter = adapter;

        dio.interceptors.add(
          AuthInterceptor(
            getIdToken: ({bool forceRefresh = false}) async {
              if (forceRefresh) {
                refreshCalls++;
                await Future<void>.delayed(const Duration(milliseconds: 20));
                return 'fresh-token';
              }
              return 'stale-token';
            },
            retryClient: retryDio,
          ),
        );

        final responses = await Future.wait([
          dio.get<Map<String, dynamic>>('/a'),
          dio.get<Map<String, dynamic>>('/b'),
          dio.get<Map<String, dynamic>>('/c'),
        ]);

        expect(responses.every((r) => r.statusCode == 200), isTrue);
        expect(refreshCalls, 1);
      },
    );

    test('does not retry non-replayable FormData requests on 401', () async {
      int refreshCalls = 0;
      final adapter = _FakeHttpClientAdapter(
        (_) async => _jsonBody({'error': 'expired'}, 401),
      );

      final dio = Dio(BaseOptions(baseUrl: 'https://api.example.com'))
        ..httpClientAdapter = adapter;
      final retryDio = Dio(BaseOptions(baseUrl: 'https://api.example.com'))
        ..httpClientAdapter = adapter;

      dio.interceptors.add(
        AuthInterceptor(
          getIdToken: ({bool forceRefresh = false}) async {
            if (forceRefresh) refreshCalls++;
            return 'stale-token';
          },
          retryClient: retryDio,
        ),
      );

      await expectLater(
        () => dio.post<dynamic>('/upload', data: FormData.fromMap({'k': 'v'})),
        throwsA(isA<DioException>()),
      );
      expect(refreshCalls, 0);
    });
  });
}
