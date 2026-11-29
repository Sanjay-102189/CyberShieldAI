import '../../domain/entities/auth_user.dart';
import '../../domain/repositories/auth_repository.dart';
import '../datasources/firebase_auth_datasource.dart';

/// Firebase implementation of [AuthRepository].
class AuthRepositoryImpl implements AuthRepository {
  AuthRepositoryImpl(this._dataSource);

  final FirebaseAuthDataSource _dataSource;

  @override
  Stream<AuthUser?> watchAuthState() => _dataSource.watchAuthState();

  @override
  AuthUser? get currentUser => _dataSource.currentUser;

  @override
  Future<AuthUser> signInWithEmail({
    required String email,
    required String password,
  }) {
    return _dataSource.signInWithEmail(email: email, password: password);
  }

  @override
  Future<AuthUser> registerWithEmail({
    required String email,
    required String password,
    String? displayName,
  }) {
    return _dataSource.registerWithEmail(
      email: email,
      password: password,
      displayName: displayName,
    );
  }

  @override
  Future<AuthUser?> signInWithGoogle() => _dataSource.signInWithGoogle();

  @override
  Future<void> sendEmailVerification() => _dataSource.sendEmailVerification();

  @override
  Future<AuthUser?> reloadUser() => _dataSource.reloadUser();

  @override
  Future<void> sendPasswordResetEmail(String email) {
    return _dataSource.sendPasswordResetEmail(email);
  }

  @override
  Future<void> signOut() => _dataSource.signOut();
}
