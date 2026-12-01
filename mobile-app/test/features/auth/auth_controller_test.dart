import 'dart:async';
import 'package:dio/dio.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:cybershield_ai/core/errors/auth_failure.dart';
import 'package:cybershield_ai/features/auth/data/datasources/user_sync_datasource.dart';
import 'package:cybershield_ai/features/auth/domain/entities/auth_user.dart';
import 'package:cybershield_ai/features/auth/domain/repositories/auth_repository.dart';
import 'package:cybershield_ai/features/auth/presentation/providers/auth_controller.dart';
import 'package:cybershield_ai/features/auth/presentation/providers/auth_state_provider.dart';

class _FakeAuthRepository implements AuthRepository {
  final _controller = StreamController<AuthUser?>.broadcast();
  AuthUser? _current;
  bool shouldThrowOnSignIn = false;
  bool nextReloadVerified = false;
  int verificationEmailsSent = 0;
  int passwordResetsSent = 0;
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
    if (shouldThrowOnSignIn) {
      throw AuthFailure.fromFirebaseCode('invalid-credential');
    }
    _current = AuthUser(uid: 'u1', email: email, emailVerified: true);
    _controller.add(_current);
    return _current!;
  }

  @override
  Future<AuthUser> registerWithEmail({
    required String email,
    required String password,
    String? displayName,
  }) async {
    verificationEmailsSent++;
    _current = AuthUser(
      uid: 'u1',
      email: email,
      emailVerified: false,
      displayName: displayName,
    );
    _controller.add(_current);
    return _current!;
  }

  @override
  Future<AuthUser?> signInWithGoogle() async {
    _current = const AuthUser(
      uid: 'g1',
      email: 'google@cybershield.ai',
      emailVerified: true,
    );
    _controller.add(_current);
    return _current;
  }

  @override
  Future<void> sendEmailVerification() async {
    verificationEmailsSent++;
  }

  @override
  Future<AuthUser?> reloadUser() async {
    if (_current != null) {
      _current = AuthUser(
        uid: _current!.uid,
        email: _current!.email,
        emailVerified: nextReloadVerified,
        displayName: _current!.displayName,
      );
      _controller.add(_current);
    }
    return _current;
  }

  @override
  Future<void> sendPasswordResetEmail(String email) async {
    passwordResetsSent++;
  }

  @override
  Future<void> signOut() async {
    signOutCalls++;
    _current = null;
    _controller.add(null);
  }

  void dispose() => _controller.close();
}

class _FakeUserSyncDataSource extends UserSyncDataSource {
  _FakeUserSyncDataSource() : super(Dio());

  @override
  Future<void> syncCurrentUser(AuthUser user) async {}
}

void main() {
  late _FakeAuthRepository fakeRepo;
  late ProviderContainer container;

  setUp(() {
    fakeRepo = _FakeAuthRepository();
    container = ProviderContainer(
      overrides: [
        authRepositoryProvider.overrideWithValue(fakeRepo),
        userSyncDataSourceProvider.overrideWithValue(_FakeUserSyncDataSource()),
      ],
    );
  });

  tearDown(() {
    container.dispose();
    fakeRepo.dispose();
  });

  test(
    'registerWithEmail sends verification email and starts cooldown',
    () async {
      final notifier = container.read(authControllerProvider.notifier);
      final ok = await notifier.registerWithEmail(
        email: 'new@cybershield.ai',
        password: 'StrongPass1',
      );

      expect(ok, isTrue);
      expect(fakeRepo.verificationEmailsSent, 1);
      final state = container.read(authControllerProvider);
      expect(state.resendCooldownSeconds, 60);
      expect(state.infoMessage, isNotNull);
    },
  );

  test(
    'signInWithEmail surfaces AuthFailure message on invalid credentials',
    () async {
      fakeRepo.shouldThrowOnSignIn = true;
      final notifier = container.read(authControllerProvider.notifier);
      final ok = await notifier.signInWithEmail(
        email: 'user@cybershield.ai',
        password: 'wrong',
      );

      expect(ok, isFalse);
      expect(
        container.read(authControllerProvider).errorMessage,
        'Invalid email or password.',
      );
    },
  );

  test('checkEmailVerified reloads user and reflects verified state', () async {
    final notifier = container.read(authControllerProvider.notifier);
    await notifier.registerWithEmail(
      email: 'new@cybershield.ai',
      password: 'StrongPass1',
    );

    expect(await notifier.checkEmailVerified(), isFalse);
    fakeRepo.nextReloadVerified = true;
    expect(await notifier.checkEmailVerified(), isTrue);
  });

  test(
    'sendPasswordResetEmail records reset and sets confirmation message',
    () async {
      final notifier = container.read(authControllerProvider.notifier);
      final ok = await notifier.sendPasswordResetEmail('user@cybershield.ai');

      expect(ok, isTrue);
      expect(fakeRepo.passwordResetsSent, 1);
      expect(container.read(authControllerProvider).infoMessage, isNotNull);
    },
  );

  test(
    'signOut clears controller state and calls repository signOut',
    () async {
      final notifier = container.read(authControllerProvider.notifier);
      await notifier.signOut();

      expect(fakeRepo.signOutCalls, 1);
      expect(container.read(authControllerProvider).resendCooldownSeconds, 0);
    },
  );
}
