import 'dart:async';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:cybershield_ai/core/router/app_router.dart';
import 'package:cybershield_ai/core/router/route_names.dart';
import 'package:cybershield_ai/features/auth/domain/entities/auth_user.dart';
import 'package:cybershield_ai/features/auth/presentation/providers/auth_state_provider.dart';

void main() {
  testWidgets(
    'GoRouter enforces auth + email-verification guards and reacts to auth changes',
    (tester) async {
      final authController = StreamController<AuthUser?>.broadcast();
      addTearDown(authController.close);

      final container = ProviderContainer(
        overrides: [
          authStateChangesProvider.overrideWith((ref) => authController.stream),
        ],
      );
      addTearDown(container.dispose);

      final router = container.read(appRouterProvider);
      String currentPath() =>
          router.routerDelegate.currentConfiguration.last.matchedLocation;

      await tester.pumpWidget(
        UncontrolledProviderScope(
          container: container,
          child: MaterialApp.router(routerConfig: router),
        ),
      );
      await tester.pump();

      // Loading state stays on /splash.
      expect(currentPath(), AppRoutes.splash);

      // Unauthenticated state -> /home redirects to /login.
      authController.add(null);
      await tester.pumpAndSettle();
      router.go(AppRoutes.home);
      await tester.pumpAndSettle();
      expect(currentPath(), AppRoutes.login);

      // Register screen is reachable.
      router.push(AppRoutes.register);
      await tester.pumpAndSettle();
      expect(currentPath(), AppRoutes.register);

      // Signed in but UNVERIFIED -> redirected to /verify-email, blocked from /home.
      authController.add(
        const AuthUser(
          uid: 'u1',
          email: 'user@cybershield.ai',
          emailVerified: false,
        ),
      );
      await tester.pumpAndSettle();
      expect(currentPath(), AppRoutes.verifyEmail);

      router.go(AppRoutes.home);
      await tester.pumpAndSettle();
      expect(currentPath(), AppRoutes.verifyEmail);

      // Email verified -> redirected to /home.
      authController.add(
        const AuthUser(
          uid: 'u1',
          email: 'user@cybershield.ai',
          emailVerified: true,
        ),
      );
      await tester.pumpAndSettle();
      expect(currentPath(), AppRoutes.home);
      expect(find.text('Authenticated Home'), findsOneWidget);

      // Verified user accessing /login redirects to /home.
      router.go(AppRoutes.login);
      await tester.pumpAndSettle();
      expect(currentPath(), AppRoutes.home);

      // Signing out returns user to /login.
      authController.add(null);
      await tester.pumpAndSettle();
      expect(currentPath(), AppRoutes.login);
    },
  );
}
