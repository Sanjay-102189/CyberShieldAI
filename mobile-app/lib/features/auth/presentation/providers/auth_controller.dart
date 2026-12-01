import 'dart:async';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import '../../../../core/errors/auth_failure.dart';
import '../../domain/entities/auth_user.dart';
import 'auth_state_provider.dart';

enum AuthActionType {
  none,
  login,
  register,
  googleSignIn,
  resetPassword,
  resendVerification,
  checkVerification,
  signOut,
}

class AuthControllerState {
  const AuthControllerState({
    this.isLoading = false,
    this.activeAction = AuthActionType.none,
    this.errorMessage,
    this.infoMessage,
    this.resendCooldownSeconds = 0,
  });

  final bool isLoading;
  final AuthActionType activeAction;
  final String? errorMessage;
  final String? infoMessage;
  final int resendCooldownSeconds;

  AuthControllerState copyWith({
    bool? isLoading,
    AuthActionType? activeAction,
    String? errorMessage,
    bool clearError = false,
    String? infoMessage,
    bool clearInfo = false,
    int? resendCooldownSeconds,
  }) {
    return AuthControllerState(
      isLoading: isLoading ?? this.isLoading,
      activeAction: activeAction ?? this.activeAction,
      errorMessage: clearError ? null : (errorMessage ?? this.errorMessage),
      infoMessage: clearInfo ? null : (infoMessage ?? this.infoMessage),
      resendCooldownSeconds:
          resendCooldownSeconds ?? this.resendCooldownSeconds,
    );
  }
}

class AuthController extends Notifier<AuthControllerState> {
  Timer? _cooldownTimer;

  @override
  AuthControllerState build() {
    ref.onDispose(() {
      _cooldownTimer?.cancel();
    });
    return const AuthControllerState();
  }

  void clearMessages() {
    state = state.copyWith(clearError: true, clearInfo: true);
  }

  Future<void> _syncVerifiedUser(AuthUser user) async {
    if (!user.emailVerified) return;
    try {
      await ref.read(userSyncDataSourceProvider).syncCurrentUser(user);
    } on AuthFailure {
      await ref.read(authRepositoryProvider).signOut();
      rethrow;
    }
  }

  Future<bool> signInWithEmail({
    required String email,
    required String password,
  }) async {
    state = state.copyWith(
      isLoading: true,
      activeAction: AuthActionType.login,
      clearError: true,
      clearInfo: true,
    );
    try {
      final user = await ref
          .read(authRepositoryProvider)
          .signInWithEmail(email: email, password: password);
      await _syncVerifiedUser(user);
      state = state.copyWith(
        isLoading: false,
        activeAction: AuthActionType.none,
      );
      return true;
    } on AuthFailure catch (e) {
      state = state.copyWith(
        isLoading: false,
        activeAction: AuthActionType.none,
        errorMessage: e.message,
      );
      return false;
    }
  }

  Future<bool> registerWithEmail({
    required String email,
    required String password,
    String? displayName,
  }) async {
    state = state.copyWith(
      isLoading: true,
      activeAction: AuthActionType.register,
      clearError: true,
      clearInfo: true,
    );
    try {
      await ref
          .read(authRepositoryProvider)
          .registerWithEmail(
            email: email,
            password: password,
            displayName: displayName,
          );
      _startResendCooldown();
      state = state.copyWith(
        isLoading: false,
        activeAction: AuthActionType.none,
        infoMessage: 'Verification email sent. Please check your inbox.',
      );
      return true;
    } on AuthFailure catch (e) {
      state = state.copyWith(
        isLoading: false,
        activeAction: AuthActionType.none,
        errorMessage: e.message,
      );
      return false;
    }
  }

  Future<bool> signInWithGoogle() async {
    state = state.copyWith(
      isLoading: true,
      activeAction: AuthActionType.googleSignIn,
      clearError: true,
      clearInfo: true,
    );
    try {
      final user = await ref.read(authRepositoryProvider).signInWithGoogle();
      if (user != null) {
        await _syncVerifiedUser(user);
      }
      state = state.copyWith(
        isLoading: false,
        activeAction: AuthActionType.none,
      );
      return true;
    } on AuthFailure catch (e) {
      state = state.copyWith(
        isLoading: false,
        activeAction: AuthActionType.none,
        errorMessage: e.code == 'google-sign-in-cancelled' ? null : e.message,
      );
      return false;
    }
  }

  Future<bool> sendPasswordResetEmail(String email) async {
    state = state.copyWith(
      isLoading: true,
      activeAction: AuthActionType.resetPassword,
      clearError: true,
      clearInfo: true,
    );
    try {
      await ref.read(authRepositoryProvider).sendPasswordResetEmail(email);
      state = state.copyWith(
        isLoading: false,
        activeAction: AuthActionType.none,
        infoMessage:
            'If an account exists for that email, a password reset link has been sent.',
      );
      return true;
    } on AuthFailure catch (e) {
      state = state.copyWith(
        isLoading: false,
        activeAction: AuthActionType.none,
        errorMessage: e.message,
      );
      return false;
    }
  }

  Future<bool> resendVerificationEmail() async {
    if (state.resendCooldownSeconds > 0) return false;

    state = state.copyWith(
      isLoading: true,
      activeAction: AuthActionType.resendVerification,
      clearError: true,
      clearInfo: true,
    );
    try {
      await ref.read(authRepositoryProvider).sendEmailVerification();
      _startResendCooldown();
      state = state.copyWith(
        isLoading: false,
        activeAction: AuthActionType.none,
        infoMessage: 'Verification email resent. Please check your inbox.',
      );
      return true;
    } on AuthFailure catch (e) {
      state = state.copyWith(
        isLoading: false,
        activeAction: AuthActionType.none,
        errorMessage: e.message,
      );
      return false;
    }
  }

  Future<bool> checkEmailVerified() async {
    state = state.copyWith(
      isLoading: true,
      activeAction: AuthActionType.checkVerification,
      clearError: true,
      clearInfo: true,
    );
    try {
      final user = await ref.read(authRepositoryProvider).reloadUser();
      final verified = user?.emailVerified ?? false;
      if (user != null && verified) {
        await _syncVerifiedUser(user);
      }
      ref.invalidate(authStateChangesProvider);
      state = state.copyWith(
        isLoading: false,
        activeAction: AuthActionType.none,
        infoMessage: verified
            ? null
            : 'Email is not verified yet. Please click the link in your inbox.',
      );
      return verified;
    } on AuthFailure catch (e) {
      state = state.copyWith(
        isLoading: false,
        activeAction: AuthActionType.none,
        errorMessage: e.message,
      );
      return false;
    }
  }

  Future<void> signOut() async {
    state = state.copyWith(
      isLoading: true,
      activeAction: AuthActionType.signOut,
      clearError: true,
      clearInfo: true,
    );
    try {
      await ref.read(authRepositoryProvider).signOut();
    } finally {
      _cooldownTimer?.cancel();
      state = const AuthControllerState();
    }
  }

  void _startResendCooldown([int seconds = 60]) {
    _cooldownTimer?.cancel();
    state = state.copyWith(resendCooldownSeconds: seconds);
    _cooldownTimer = Timer.periodic(const Duration(seconds: 1), (timer) {
      final remaining = state.resendCooldownSeconds - 1;
      if (remaining <= 0) {
        timer.cancel();
        state = state.copyWith(resendCooldownSeconds: 0);
      } else {
        state = state.copyWith(resendCooldownSeconds: remaining);
      }
    });
  }
}

final authControllerProvider =
    NotifierProvider<AuthController, AuthControllerState>(AuthController.new);
