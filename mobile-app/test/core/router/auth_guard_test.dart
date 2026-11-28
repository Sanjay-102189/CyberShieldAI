import 'package:flutter_test/flutter_test.dart';
import 'package:cybershield_ai/core/router/auth_guard.dart';
import 'package:cybershield_ai/core/router/route_names.dart';

void main() {
  group('authRedirect guard', () {
    test('stays on /splash when auth state is loading/unknown', () {
      expect(
        authRedirect(isAuthenticated: null, matchedLocation: AppRoutes.splash),
        isNull,
      );
    });

    test('redirects non-splash route to /splash while auth state is unknown', () {
      expect(
        authRedirect(isAuthenticated: null, matchedLocation: AppRoutes.home),
        AppRoutes.splash,
      );
    });

    test('redirects unauthenticated access to /home to /login with from param', () {
      expect(
        authRedirect(isAuthenticated: false, matchedLocation: AppRoutes.home),
        '${AppRoutes.login}?from=%2Fhome',
      );
    });

    test('allows unauthenticated users on /welcome, /login, /register, /splash', () {
      for (final route in [
        AppRoutes.splash,
        AppRoutes.welcome,
        AppRoutes.login,
        AppRoutes.register,
      ]) {
        expect(
          authRedirect(isAuthenticated: false, matchedLocation: route),
          isNull,
          reason: '$route should be allowed when unauthenticated',
        );
      }
    });

    test('redirects authenticated access on /login to /home', () {
      expect(
        authRedirect(isAuthenticated: true, matchedLocation: AppRoutes.login),
        AppRoutes.home,
      );
    });

    test('redirects authenticated access on /register to /home', () {
      expect(
        authRedirect(isAuthenticated: true, matchedLocation: AppRoutes.register),
        AppRoutes.home,
      );
    });

    test('redirects authenticated user from /splash to /home', () {
      expect(
        authRedirect(isAuthenticated: true, matchedLocation: AppRoutes.splash),
        AppRoutes.home,
      );
    });

    test('preserves safe from deep-link destination after login', () {
      expect(
        authRedirect(
          isAuthenticated: true,
          matchedLocation: AppRoutes.login,
          queryParameters: {'from': AppRoutes.home},
        ),
        AppRoutes.home,
      );
    });

    test('rejects external or protocol-relative from deep-link values', () {
      for (final unsafe in [
        'https://evil.com',
        '//evil.com',
        '/login',
        'javascript:alert(1)',
      ]) {
        expect(
          authRedirect(
            isAuthenticated: true,
            matchedLocation: AppRoutes.login,
            queryParameters: {'from': unsafe},
          ),
          AppRoutes.home,
          reason: '$unsafe must fall back to /home',
        );
      }
    });

    test('allows authenticated access to /home', () {
      expect(
        authRedirect(isAuthenticated: true, matchedLocation: AppRoutes.home),
        isNull,
      );
    });
  });
}
