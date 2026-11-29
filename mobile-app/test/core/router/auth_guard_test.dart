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

    test(
      'redirects non-splash route to /splash while auth state is unknown',
      () {
        expect(
          authRedirect(isAuthenticated: null, matchedLocation: AppRoutes.home),
          AppRoutes.splash,
        );
      },
    );

    test(
      'redirects unauthenticated access to /home to /login with from param',
      () {
        expect(
          authRedirect(isAuthenticated: false, matchedLocation: AppRoutes.home),
          '${AppRoutes.login}?from=%2Fhome',
        );
      },
    );

    test('redirects unauthenticated access to /verify-email to /login', () {
      expect(
        authRedirect(
          isAuthenticated: false,
          matchedLocation: AppRoutes.verifyEmail,
        ),
        AppRoutes.login,
      );
    });

    test('allows unauthenticated users on auth & splash routes', () {
      for (final route in [
        AppRoutes.splash,
        AppRoutes.welcome,
        AppRoutes.login,
        AppRoutes.register,
        AppRoutes.forgotPassword,
      ]) {
        expect(
          authRedirect(isAuthenticated: false, matchedLocation: route),
          isNull,
          reason: '$route should be allowed when unauthenticated',
        );
      }
    });

    test('redirects signed-in unverified user on /home to /verify-email', () {
      expect(
        authRedirect(
          isAuthenticated: true,
          isEmailVerified: false,
          matchedLocation: AppRoutes.home,
        ),
        AppRoutes.verifyEmail,
      );
    });

    test(
      'redirects signed-in unverified user on /login or /splash to /verify-email',
      () {
        for (final route in [
          AppRoutes.splash,
          AppRoutes.login,
          AppRoutes.register,
        ]) {
          expect(
            authRedirect(
              isAuthenticated: true,
              isEmailVerified: false,
              matchedLocation: route,
            ),
            AppRoutes.verifyEmail,
          );
        }
      },
    );

    test('allows signed-in unverified user on /verify-email', () {
      expect(
        authRedirect(
          isAuthenticated: true,
          isEmailVerified: false,
          matchedLocation: AppRoutes.verifyEmail,
        ),
        isNull,
      );
    });

    test(
      'redirects verified user on /login, /register, /verify-email, /splash to /home',
      () {
        for (final route in [
          AppRoutes.splash,
          AppRoutes.welcome,
          AppRoutes.login,
          AppRoutes.register,
          AppRoutes.forgotPassword,
          AppRoutes.verifyEmail,
        ]) {
          expect(
            authRedirect(
              isAuthenticated: true,
              isEmailVerified: true,
              matchedLocation: route,
            ),
            AppRoutes.home,
          );
        }
      },
    );

    test('preserves safe from deep-link destination after verified login', () {
      expect(
        authRedirect(
          isAuthenticated: true,
          isEmailVerified: true,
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
            isEmailVerified: true,
            matchedLocation: AppRoutes.login,
            queryParameters: {'from': unsafe},
          ),
          AppRoutes.home,
          reason: '$unsafe must fall back to /home',
        );
      }
    });

    test('allows verified user on /home', () {
      expect(
        authRedirect(
          isAuthenticated: true,
          isEmailVerified: true,
          matchedLocation: AppRoutes.home,
        ),
        isNull,
      );
    });

    test('redirects to /login?authError=1 when hasAuthError is true', () {
      expect(
        authRedirect(
          isAuthenticated: false,
          hasAuthError: true,
          matchedLocation: AppRoutes.home,
        ),
        '${AppRoutes.login}?authError=1',
      );
      expect(
        authRedirect(
          isAuthenticated: false,
          hasAuthError: true,
          matchedLocation: AppRoutes.login,
          queryParameters: {'authError': '1'},
        ),
        isNull,
      );
    });
  });
}
