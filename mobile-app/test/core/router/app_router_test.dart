import 'dart:async';
import 'package:firebase_auth/firebase_auth.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:cybershield_ai/core/router/app_router.dart';
import 'package:cybershield_ai/core/router/route_names.dart';
import 'package:cybershield_ai/features/auth/presentation/providers/auth_state_provider.dart';

class _FakeUser implements User {
  @override
  String get uid => 'test-uid';

  @override
  String? get email => 'user@cybershield.ai';

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

void main() {
  testWidgets('GoRouter enforces auth guards and reacts to auth state changes', (
    tester,
  ) async {
    final authController = StreamController<User?>.broadcast();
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

    // While loading, stays on /splash without a redirect loop.
    expect(currentPath(), AppRoutes.splash);

    // Emit unauthenticated state -> splash stays on /splash (no loop),
    // and unauthenticated access to /home redirects to /login.
    authController.add(null);
    await tester.pumpAndSettle();
    expect(currentPath(), AppRoutes.splash);

    router.go(AppRoutes.home);
    await tester.pumpAndSettle();
    expect(currentPath(), AppRoutes.login);
    expect(find.text('Welcome Back'), findsOneWidget);

    // Existing register screen is reachable from login.
    router.push(AppRoutes.register);
    await tester.pumpAndSettle();
    expect(currentPath(), AppRoutes.register);
    expect(find.text('Create Account'), findsWidgets);

    // Emit authenticated state -> /register redirects to /home.
    authController.add(_FakeUser());
    await tester.pumpAndSettle();
    expect(currentPath(), AppRoutes.home);
    expect(find.text('Authenticated Home'), findsOneWidget);

    // Authenticated access to /login redirects to /home.
    router.go(AppRoutes.login);
    await tester.pumpAndSettle();
    expect(currentPath(), AppRoutes.home);

    // Signing out (stream emits null) returns user to /login.
    authController.add(null);
    await tester.pumpAndSettle();
    expect(currentPath(), AppRoutes.login);
  });
}
