import 'package:firebase_auth/firebase_auth.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:google_sign_in/google_sign_in.dart';
import '../../../../core/network/dio_client.dart';
import '../../data/datasources/firebase_auth_datasource.dart';
import '../../data/datasources/user_sync_datasource.dart';
import '../../data/repositories/auth_repository_impl.dart';
import '../../domain/entities/auth_user.dart';
import '../../domain/repositories/auth_repository.dart';

/// Provides the FirebaseAuth instance so it can be overridden in tests.
final firebaseAuthProvider = Provider<FirebaseAuth>((ref) {
  return FirebaseAuth.instance;
});

/// Provides the GoogleSignIn instance so it can be overridden in tests.
final googleSignInProvider = Provider<GoogleSignIn>((ref) {
  return GoogleSignIn();
});

final firebaseAuthDataSourceProvider = Provider<FirebaseAuthDataSource>((ref) {
  return FirebaseAuthDataSource(
    firebaseAuth: ref.watch(firebaseAuthProvider),
    googleSignIn: ref.watch(googleSignInProvider),
  );
});

final authRepositoryProvider = Provider<AuthRepository>((ref) {
  return AuthRepositoryImpl(ref.watch(firebaseAuthDataSourceProvider));
});

/// Streams the current authenticated user (including reload/verification updates).
final authStateChangesProvider = StreamProvider<AuthUser?>((ref) {
  return ref.watch(authRepositoryProvider).watchAuthState();
});

/// Provides the backend user-provisioning datasource (`POST /api/v1/users/me`).
final userSyncDataSourceProvider = Provider<UserSyncDataSource>((ref) {
  return UserSyncDataSource(ref.watch(dioProvider));
});

/// Ensures an already-signed-in, verified Firebase user is idempotently
/// provisioned on the backend even after an app cold-start.
final userProfileSyncProvider = FutureProvider.autoDispose<void>((ref) async {
  final user = ref.watch(authStateChangesProvider).valueOrNull;
  if (user == null || !user.emailVerified) {
    return;
  }
  await ref.read(userSyncDataSourceProvider).syncCurrentUser(user);
});
