import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';
import 'package:cybershield_ai/core/errors/auth_failure.dart';
import 'package:cybershield_ai/features/auth/data/datasources/user_sync_datasource.dart';
import 'package:cybershield_ai/features/auth/domain/entities/auth_user.dart';
import 'package:cybershield_ai/features/auth/domain/repositories/auth_repository.dart';
import 'package:cybershield_ai/features/auth/presentation/providers/auth_controller.dart';
import 'package:cybershield_ai/features/auth/presentation/providers/auth_state_provider.dart';
import 'package:cybershield_ai/features/scans/domain/entities/scan_failure.dart';
import 'package:dio/dio.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';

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

class _FakeAuthRepo implements AuthRepository {
  final _controller = StreamController<AuthUser?>.broadcast();
  AuthUser? _current;
  int signOutCalls = 0;

  @override
  AuthUser? get currentUser => _current;

  @override
  Stream<AuthUser?> watchAuthState() => _controller.stream;

  @override
  Future<AuthUser> signInWithEmail({
    required String email,
    required String password,
  }) async {
    _current = AuthUser(
      uid: 'u1',
      email: email,
      emailVerified: true,
      displayName: 'Alice',
    );
    _controller.add(_current);
    return _current!;
  }

  @override
  Future<AuthUser?> signInWithGoogle() async {
    _current = const AuthUser(
      uid: 'g1',
      email: 'alice@example.com',
      emailVerified: true,
      displayName: 'Alice Google',
    );
    _controller.add(_current);
    return _current;
  }

  @override
  Future<AuthUser?> reloadUser() async {
    _current = const AuthUser(
      uid: 'u1',
      email: 'alice@example.com',
      emailVerified: true,
    );
    _controller.add(_current);
    return _current;
  }

  @override
  Future<void> signOut() async {
    signOutCalls += 1;
    _current = null;
    _controller.add(null);
  }

  @override
  Future<AuthUser> registerWithEmail({
    required String email,
    required String password,
    String? displayName,
  }) => throw UnimplementedError();

  @override
  Future<void> sendEmailVerification() => throw UnimplementedError();

  @override
  Future<void> sendPasswordResetEmail(String email) =>
      throw UnimplementedError();

  void dispose() => _controller.close();
}

void main() {
  group('UserSyncDataSource', () {
    test(
      'calls POST /api/v1/users/me idempotently for new (201) and existing (200) users',
      () async {
        final calls = <String>[];
        var status = 201;
        final dio = Dio(BaseOptions(baseUrl: 'http://127.0.0.1:5000'))
          ..httpClientAdapter = _FakeHttpClientAdapter((options) async {
            calls.add('${options.method} ${options.path}');
            return _jsonBody({
              'success': true,
              'data': {
                'uid': 'u1',
                'email': 'alice@example.com',
                'status': 'active',
              },
            }, status);
          });

        final ds = UserSyncDataSource(dio);
        const user = AuthUser(
          uid: 'u1',
          email: 'alice@example.com',
          emailVerified: true,
          displayName: 'Alice',
        );

        await ds.syncCurrentUser(user);
        status = 200;
        await ds.syncCurrentUser(user);

        expect(calls, ['POST /api/v1/users/me', 'POST /api/v1/users/me']);
      },
    );

    test(
      'maps disabled account (AUTH_005), USER_002, VAL_001, RATE_001, SRV_001, and unknown HTTP errors',
      () async {
        var code = 'AUTH_005';
        var status = 403;
        final dio = Dio(BaseOptions(baseUrl: 'http://127.0.0.1:5000'))
          ..httpClientAdapter = _FakeHttpClientAdapter((_) async {
            return _jsonBody({
              'success': false,
              'error': {'code': code, 'message': 'Backend detail'},
            }, status);
          });

        final ds = UserSyncDataSource(dio);
        const user = AuthUser(
          uid: 'u1',
          email: 'alice@example.com',
          emailVerified: true,
        );

        await expectLater(
          () => ds.syncCurrentUser(user),
          throwsA(
            isA<AuthFailure>().having((f) => f.code, 'code', 'user-disabled'),
          ),
        );

        code = 'USER_002';
        status = 409;
        await expectLater(
          () => ds.syncCurrentUser(user),
          throwsA(
            isA<AuthFailure>()
                .having((f) => f.code, 'code', 'email-already-in-use')
                .having((f) => f.message, 'message', contains('USER_002')),
          ),
        );

        code = 'VAL_001';
        status = 400;
        await expectLater(
          () => ds.syncCurrentUser(user),
          throwsA(
            isA<AuthFailure>()
                .having((f) => f.code, 'code', 'user-sync-validation')
                .having((f) => f.message, 'message', contains('VAL_001')),
          ),
        );

        code = 'RATE_001';
        status = 429;
        await expectLater(
          () => ds.syncCurrentUser(user),
          throwsA(
            isA<AuthFailure>()
                .having((f) => f.code, 'code', 'too-many-requests')
                .having((f) => f.message, 'message', contains('RATE_001')),
          ),
        );

        code = 'SRV_001';
        status = 500;
        await expectLater(
          () => ds.syncCurrentUser(user),
          throwsA(
            isA<AuthFailure>()
                .having((f) => f.code, 'code', 'user-sync-server-error')
                .having(
                  (f) => f.message,
                  'message',
                  contains('HTTP 500, SRV_001'),
                ),
          ),
        );

        code = 'CUSTOM_999';
        status = 502;
        await expectLater(
          () => ds.syncCurrentUser(user),
          throwsA(
            isA<AuthFailure>()
                .having((f) => f.code, 'code', 'user-sync-failed')
                .having(
                  (f) => f.message,
                  'message',
                  contains('HTTP 502, CUSTOM_999'),
                ),
          ),
        );
      },
    );

    test(
      'classifies connectionError, timeouts, and unknown DioException without exposing sensitive data',
      () async {
        var errorType = DioExceptionType.connectionError;
        final dio = Dio(BaseOptions(baseUrl: 'http://127.0.0.1:5000'))
          ..httpClientAdapter = _FakeHttpClientAdapter((options) async {
            throw DioException(requestOptions: options, type: errorType);
          });

        final ds = UserSyncDataSource(dio);
        const user = AuthUser(
          uid: 'u1',
          email: 'alice@example.com',
          emailVerified: true,
        );

        await expectLater(
          () => ds.syncCurrentUser(user),
          throwsA(
            isA<AuthFailure>()
                .having((f) => f.code, 'code', 'user-sync-connection-error')
                .having(
                  (f) => f.message,
                  'message',
                  contains('connectionError'),
                ),
          ),
        );

        errorType = DioExceptionType.connectionTimeout;
        await expectLater(
          () => ds.syncCurrentUser(user),
          throwsA(
            isA<AuthFailure>()
                .having((f) => f.code, 'code', 'user-sync-timeout')
                .having(
                  (f) => f.message,
                  'message',
                  contains('connectionTimeout'),
                ),
          ),
        );

        errorType = DioExceptionType.receiveTimeout;
        await expectLater(
          () => ds.syncCurrentUser(user),
          throwsA(
            isA<AuthFailure>()
                .having((f) => f.code, 'code', 'user-sync-timeout')
                .having(
                  (f) => f.message,
                  'message',
                  contains('receiveTimeout'),
                ),
          ),
        );

        errorType = DioExceptionType.unknown;
        await expectLater(
          () => ds.syncCurrentUser(user),
          throwsA(
            isA<AuthFailure>()
                .having((f) => f.code, 'code', 'user-sync-failed')
                .having((f) => f.message, 'message', contains('unknown')),
          ),
        );
      },
    );
  });

  group('AuthController user provisioning integration', () {
    test(
      'synchronizes verified user on signInWithEmail, signInWithGoogle, and checkEmailVerified',
      () async {
        var syncCalls = 0;
        final dio = Dio(BaseOptions(baseUrl: 'http://127.0.0.1:5000'))
          ..httpClientAdapter = _FakeHttpClientAdapter((_) async {
            syncCalls += 1;
            return _jsonBody({
              'success': true,
              'data': {'uid': 'u1'},
            }, 200);
          });

        final repo = _FakeAuthRepo();
        final container = ProviderContainer(
          overrides: [
            authRepositoryProvider.overrideWithValue(repo),
            userSyncDataSourceProvider.overrideWithValue(
              UserSyncDataSource(dio),
            ),
          ],
        );
        addTearDown(() {
          container.dispose();
          repo.dispose();
        });

        final controller = container.read(authControllerProvider.notifier);

        expect(
          await controller.signInWithEmail(
            email: 'alice@example.com',
            password: 'Password1!',
          ),
          isTrue,
        );
        expect(await controller.signInWithGoogle(), isTrue);
        expect(await controller.checkEmailVerified(), isTrue);
        expect(syncCalls, 3);
        expect(repo.signOutCalls, 0);
      },
    );

    test(
      'signs out and exposes error when backend user synchronization fails',
      () async {
        final dio = Dio(BaseOptions(baseUrl: 'http://127.0.0.1:5000'))
          ..httpClientAdapter = _FakeHttpClientAdapter((_) async {
            return _jsonBody({
              'success': false,
              'error': {'code': 'SRV_001', 'message': 'DB error'},
            }, 500);
          });

        final repo = _FakeAuthRepo();
        final container = ProviderContainer(
          overrides: [
            authRepositoryProvider.overrideWithValue(repo),
            userSyncDataSourceProvider.overrideWithValue(
              UserSyncDataSource(dio),
            ),
          ],
        );
        addTearDown(() {
          container.dispose();
          repo.dispose();
        });

        final controller = container.read(authControllerProvider.notifier);
        final ok = await controller.signInWithEmail(
          email: 'alice@example.com',
          password: 'Password1!',
        );

        expect(ok, isFalse);
        expect(repo.signOutCalls, 1);
        expect(
          container.read(authControllerProvider).errorMessage,
          contains('SRV_001'),
        );
      },
    );
  });

  group('ScanFailure USER_001 mapping', () {
    test(
      'maps USER_001 to explicit account-provisioning message instead of server error',
      () {
        final failure = ScanFailure.fromBackendCode(
          code: 'USER_001',
          statusCode: 404,
        );

        expect(failure.code, 'USER_001');
        expect(failure.statusCode, 404);
        expect(failure.message, contains('provisioned'));
        expect(failure.message, isNot(contains('server error')));
      },
    );
  });
}
