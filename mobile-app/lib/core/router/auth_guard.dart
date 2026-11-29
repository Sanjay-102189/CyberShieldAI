import 'route_names.dart';

/// Pure authentication and email-verification redirect guard for GoRouter.
///
/// [isAuthenticated]:
/// - `null` while Firebase auth state is still initializing/loading.
/// - `false` when unauthenticated.
/// - `true` when authenticated.
///
/// [isEmailVerified]:
/// - Checked when [isAuthenticated] is `true`.
/// - Unverified users cannot access `/home` and are routed to `/verify-email`.
String? authRedirect({
  required bool? isAuthenticated,
  bool isEmailVerified = false,
  bool hasAuthError = false,
  required String matchedLocation,
  Map<String, String> queryParameters = const {},
}) {
  final isAuthRoute =
      matchedLocation == AppRoutes.login ||
      matchedLocation == AppRoutes.register ||
      matchedLocation == AppRoutes.forgotPassword ||
      matchedLocation == AppRoutes.welcome;

  if (hasAuthError) {
    if (matchedLocation == AppRoutes.login &&
        queryParameters['authError'] == '1') {
      return null;
    }
    if (isAuthRoute && matchedLocation != AppRoutes.welcome) {
      return null;
    }
    return '${AppRoutes.login}?authError=1';
  }

  // Allow Firebase auth state to resolve on splash without premature redirects.
  if (isAuthenticated == null) {
    return matchedLocation == AppRoutes.splash ? null : AppRoutes.splash;
  }

  if (!isAuthenticated) {
    // Unauthenticated users cannot access protected routes or verify-email.
    if (matchedLocation == AppRoutes.home ||
        matchedLocation.startsWith('${AppRoutes.home}/') ||
        matchedLocation == AppRoutes.verifyEmail) {
      if (matchedLocation == AppRoutes.verifyEmail) {
        return AppRoutes.login;
      }
      final from = Uri.encodeComponent(matchedLocation);
      return '${AppRoutes.login}?from=$from';
    }
    return null;
  }

  // Signed in, but email is not verified: enforce verification-pending screen.
  if (!isEmailVerified) {
    if (matchedLocation == AppRoutes.verifyEmail) {
      return null;
    }
    return AppRoutes.verifyEmail;
  }

  // Authenticated & verified user: redirect away from auth/verification/splash routes.
  if (isAuthRoute ||
      matchedLocation == AppRoutes.splash ||
      matchedLocation == AppRoutes.verifyEmail) {
    final from = queryParameters['from'];
    if (_isSafePostAuthRedirect(from)) {
      return from;
    }
    return AppRoutes.home;
  }

  return null;
}

bool _isSafePostAuthRedirect(String? from) {
  if (from == null || !from.startsWith('/') || from.startsWith('//')) {
    return false;
  }
  final uri = Uri.tryParse(from);
  if (uri == null || uri.hasScheme || uri.hasAuthority) {
    return false;
  }
  return from == AppRoutes.home || from.startsWith('${AppRoutes.home}/');
}
