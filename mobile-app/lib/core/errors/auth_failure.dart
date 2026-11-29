/// User-safe authentication failure mapped from Firebase Auth or Google Sign-In.
class AuthFailure implements Exception {
  const AuthFailure({required this.code, required this.message});

  final String code;
  final String message;

  factory AuthFailure.fromFirebaseCode(String code) {
    switch (code) {
      case 'invalid-email':
        return const AuthFailure(
          code: 'invalid-email',
          message: 'Please enter a valid email address.',
        );
      case 'user-disabled':
        return const AuthFailure(
          code: 'user-disabled',
          message: 'This account has been disabled. Contact support.',
        );
      case 'user-not-found':
      case 'wrong-password':
      case 'invalid-credential':
        return const AuthFailure(
          code: 'invalid-credential',
          message: 'Invalid email or password.',
        );
      case 'email-already-in-use':
        return const AuthFailure(
          code: 'email-already-in-use',
          message: 'An account already exists with this email address.',
        );
      case 'weak-password':
        return const AuthFailure(
          code: 'weak-password',
          message:
              'Password is too weak. Use at least 8 characters with uppercase, lowercase, and a number.',
        );
      case 'too-many-requests':
        return const AuthFailure(
          code: 'too-many-requests',
          message: 'Too many attempts. Please wait a moment and try again.',
        );
      case 'network-request-failed':
        return const AuthFailure(
          code: 'network-request-failed',
          message:
              'Network error. Check your internet connection and try again.',
        );
      case 'operation-not-allowed':
        return const AuthFailure(
          code: 'operation-not-allowed',
          message: 'This sign-in method is not enabled.',
        );
      case 'account-exists-with-different-credential':
        return const AuthFailure(
          code: 'account-exists-with-different-credential',
          message: 'An account already exists with a different sign-in method.',
        );
      case 'requires-recent-login':
        return const AuthFailure(
          code: 'requires-recent-login',
          message: 'Please sign in again to complete this action.',
        );
      case 'google-sign-in-cancelled':
        return const AuthFailure(
          code: 'google-sign-in-cancelled',
          message: 'Google Sign-In was cancelled.',
        );
      case 'google-sign-in-failed':
        return const AuthFailure(
          code: 'google-sign-in-failed',
          message: 'Google Sign-In failed. Please try again.',
        );
      default:
        return AuthFailure(
          code: code,
          message: 'Authentication failed. Please try again.',
        );
    }
  }

  @override
  String toString() => 'AuthFailure($code: $message)';
}
