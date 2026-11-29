import 'package:firebase_auth/firebase_auth.dart';
import 'package:flutter/services.dart';
import 'package:google_sign_in/google_sign_in.dart';
import '../../../../core/errors/auth_failure.dart';
import '../../domain/entities/auth_user.dart';

/// Wraps FirebaseAuth and GoogleSignIn SDK calls and maps errors to [AuthFailure].
class FirebaseAuthDataSource {
  FirebaseAuthDataSource({
    required this._firebaseAuth,
    required this._googleSignIn,
  });

  final FirebaseAuth _firebaseAuth;
  final GoogleSignIn _googleSignIn;

  AuthUser? _mapUser(User? user) {
    if (user == null) return null;
    return AuthUser(
      uid: user.uid,
      email: user.email,
      emailVerified: user.emailVerified,
      displayName: user.displayName,
    );
  }

  Stream<AuthUser?> watchAuthState() {
    // userChanges() emits on sign-in, sign-out, and reload() updates (e.g. emailVerified).
    return _firebaseAuth.userChanges().map(_mapUser);
  }

  AuthUser? get currentUser => _mapUser(_firebaseAuth.currentUser);

  Future<AuthUser> signInWithEmail({
    required String email,
    required String password,
  }) async {
    try {
      final credential = await _firebaseAuth.signInWithEmailAndPassword(
        email: email.trim(),
        password: password,
      );
      final user = _mapUser(credential.user);
      if (user == null) {
        throw AuthFailure.fromFirebaseCode('unknown');
      }
      return user;
    } on FirebaseAuthException catch (e) {
      throw AuthFailure.fromFirebaseCode(e.code);
    } catch (_) {
      throw AuthFailure.fromFirebaseCode('unknown');
    }
  }

  Future<AuthUser> registerWithEmail({
    required String email,
    required String password,
    String? displayName,
  }) async {
    try {
      final credential = await _firebaseAuth.createUserWithEmailAndPassword(
        email: email.trim(),
        password: password,
      );
      final firebaseUser = credential.user;
      if (firebaseUser == null) {
        throw AuthFailure.fromFirebaseCode('unknown');
      }

      final trimmedName = displayName?.trim();
      if (trimmedName != null && trimmedName.isNotEmpty) {
        await firebaseUser.updateDisplayName(trimmedName);
      }

      await firebaseUser.sendEmailVerification();
      await firebaseUser.reload();

      final refreshed = _mapUser(_firebaseAuth.currentUser);
      return refreshed ?? _mapUser(firebaseUser)!;
    } on FirebaseAuthException catch (e) {
      throw AuthFailure.fromFirebaseCode(e.code);
    } catch (_) {
      throw AuthFailure.fromFirebaseCode('unknown');
    }
  }

  Future<AuthUser?> signInWithGoogle() async {
    try {
      final googleUser = await _googleSignIn.signIn();
      if (googleUser == null) {
        throw AuthFailure.fromFirebaseCode('google-sign-in-cancelled');
      }

      final googleAuth = await googleUser.authentication;
      final oauthCredential = GoogleAuthProvider.credential(
        accessToken: googleAuth.accessToken,
        idToken: googleAuth.idToken,
      );

      final userCredential = await _firebaseAuth.signInWithCredential(
        oauthCredential,
      );
      return _mapUser(userCredential.user);
    } on AuthFailure {
      rethrow;
    } on FirebaseAuthException catch (e) {
      throw AuthFailure.fromFirebaseCode(e.code);
    } on PlatformException {
      throw AuthFailure.fromFirebaseCode('google-sign-in-failed');
    } catch (_) {
      throw AuthFailure.fromFirebaseCode('google-sign-in-failed');
    }
  }

  Future<void> sendEmailVerification() async {
    try {
      final user = _firebaseAuth.currentUser;
      if (user == null) {
        throw AuthFailure.fromFirebaseCode('user-not-found');
      }
      await user.sendEmailVerification();
    } on AuthFailure {
      rethrow;
    } on FirebaseAuthException catch (e) {
      throw AuthFailure.fromFirebaseCode(e.code);
    } catch (_) {
      throw AuthFailure.fromFirebaseCode('unknown');
    }
  }

  Future<AuthUser?> reloadUser() async {
    try {
      final user = _firebaseAuth.currentUser;
      if (user == null) return null;
      await user.reload();
      return _mapUser(_firebaseAuth.currentUser);
    } on FirebaseAuthException catch (e) {
      throw AuthFailure.fromFirebaseCode(e.code);
    } catch (_) {
      throw AuthFailure.fromFirebaseCode('unknown');
    }
  }

  Future<void> sendPasswordResetEmail(String email) async {
    try {
      await _firebaseAuth.sendPasswordResetEmail(email: email.trim());
    } on FirebaseAuthException catch (e) {
      throw AuthFailure.fromFirebaseCode(e.code);
    } catch (_) {
      throw AuthFailure.fromFirebaseCode('unknown');
    }
  }

  Future<void> signOut() async {
    await _firebaseAuth.signOut();
    try {
      await _googleSignIn.signOut();
    } catch (_) {
      // Best-effort Google session sign-out; Firebase session is already cleared.
    }
  }
}
