import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:cybershield_ai/features/auth/presentation/providers/auth_state_provider.dart';
import 'package:cybershield_ai/main.dart';

void main() {
  testWidgets(
    'CyberShieldAI boots to SplashScreen and transitions to Welcome',
    (WidgetTester tester) async {
      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            authStateChangesProvider.overrideWith((ref) => Stream.value(null)),
          ],
          child: const CyberShieldAI(),
        ),
      );

      expect(find.text('CyberShield AI'), findsOneWidget);
      expect(find.text('AI Powered Cyber Threat Analyzer'), findsOneWidget);

      await tester.pump(const Duration(seconds: 3));
      await tester.pumpAndSettle();

      expect(find.text('Welcome to CyberShield AI'), findsOneWidget);
    },
  );
}
