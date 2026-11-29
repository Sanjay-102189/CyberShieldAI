import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:cybershield_ai/features/auth/presentation/screens/forgot_password_screen.dart';
import 'package:cybershield_ai/features/auth/presentation/screens/login_screen.dart';
import 'package:cybershield_ai/features/auth/presentation/screens/register_screen.dart';

void main() {
  testWidgets('LoginScreen validates empty email and password', (tester) async {
    await tester.pumpWidget(
      const ProviderScope(child: MaterialApp(home: LoginScreen())),
    );

    await tester.tap(find.text('Login'));
    await tester.pump();

    expect(find.text('Email is required.'), findsOneWidget);
    expect(find.text('Password is required.'), findsOneWidget);
  });

  testWidgets(
    'RegisterScreen validates strong password and matching confirmation',
    (tester) async {
      await tester.pumpWidget(
        const ProviderScope(child: MaterialApp(home: RegisterScreen())),
      );

      await tester.enterText(
        find.byType(TextFormField).at(1),
        'user@cybershield.ai',
      );
      await tester.enterText(find.byType(TextFormField).at(2), 'weak');
      await tester.enterText(find.byType(TextFormField).at(3), 'different');

      final submitButton = find.widgetWithText(
        ElevatedButton,
        'Create Account',
      );
      await tester.ensureVisible(submitButton);
      await tester.tap(submitButton);
      await tester.pump();

      expect(
        find.text('Password must be at least 8 characters.'),
        findsOneWidget,
      );
      expect(find.text('Passwords do not match.'), findsOneWidget);
    },
  );

  testWidgets('ForgotPasswordScreen validates email input', (tester) async {
    await tester.pumpWidget(
      const ProviderScope(child: MaterialApp(home: ForgotPasswordScreen())),
    );

    await tester.tap(find.text('Send Reset Link'));
    await tester.pump();

    expect(find.text('Email is required.'), findsOneWidget);
  });
}
