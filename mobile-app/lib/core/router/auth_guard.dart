import 'route_names.dart';

/// Pure authentication redirect guard for GoRouter.
///
/// [isAuthenticated]:
/// - `null` while Firebase auth state is still initializing/loading.
/// - `false` when unauthenticated.
/// - `true` when authenticated.
///
/// Email verification is NOT enforced at the router guard level in Step 3;
/// any signed-in Firebase user is treated as authenticated until Step 4
/// introduces the verification policy and workflow.
String? authRedirect({
  required bool? isAuthenticated,
  required String matchedLocation,
  Map<String, String> queryParameters = const {},
}) {
  final isAuthRoute = matchedLocation == AppRoutes.login ||
      matchedLocation == AppRoutes.register ||
      matchedLocation == AppRoutes.welcome;

  // Allow Firebase auth state to resolve on splash without premature redirects.
  if (isAuthenticated == null) {
    return matchedLocation == AppRoutes.splash ? null : AppRoutes.splash;
  }

  if (!isAuthenticated) {
    // Unauthenticated users cannot access protected routes like /home.
    if (matchedLocation == AppRoutes.home ||
        matchedLocation.startsWith('${AppRoutes.home}/')) {
      final from = Uri.encodeComponent(matchedLocation);
      return '${AppRoutes.login}?from=$from';
    }
    // Allow /splash, /welcome, /login, /register without redirect loops.
    return null;
  }

  // Authenticated user: redirect away from splash/welcome/login/register.
  if (isAuthRoute || matchedLocation == AppRoutes.splash) {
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
