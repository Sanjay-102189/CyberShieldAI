import '../entities/auth_user.dart';

/// Contract for Firebase-backed authentication operations.
abstract class AuthRepository {
  Stream<AuthUser?> watchAuthState();

  AuthUser? get currentUser;

  Future<AuthUser> signInWithEmail({
    required String email,
    required String password,
  });

  Future<AuthUser> registerWithEmail({
    required String email,
    required String password,
    String? displayName,
  });

  Future<AuthUser?> signInWithGoogle();

  Future<void> sendEmailVerification();

  Future<AuthUser?> reloadUser();

  Future<void> sendPasswordResetEmail(String email);

  Future<void> signOut();
}
