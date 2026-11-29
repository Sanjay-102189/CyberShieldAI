import 'package:flutter_test/flutter_test.dart';
import 'package:cybershield_ai/core/utils/validators.dart';

void main() {
  group('Validators', () {
    test('validateEmail rejects empty and malformed emails', () {
      expect(Validators.validateEmail(''), isNotNull);
      expect(Validators.validateEmail('not-an-email'), isNotNull);
      expect(Validators.validateEmail('user@domain'), isNotNull);
      expect(Validators.validateEmail('user@cybershield.ai'), isNull);
    });

    test('validateLoginPassword requires non-empty password', () {
      expect(Validators.validateLoginPassword(''), isNotNull);
      expect(Validators.validateLoginPassword('abc'), isNull);
    });

    test(
      'validateRegistrationPassword enforces length, upper, lower, digit',
      () {
        expect(Validators.validateRegistrationPassword('short1A'), isNotNull);
        expect(
          Validators.validateRegistrationPassword('alllowercase1'),
          isNotNull,
        );
        expect(
          Validators.validateRegistrationPassword('ALLUPPERCASE1'),
          isNotNull,
        );
        expect(
          Validators.validateRegistrationPassword('NoNumbersHere'),
          isNotNull,
        );
        expect(Validators.validateRegistrationPassword('StrongPass1'), isNull);
      },
    );

    test('validateConfirmPassword checks equality', () {
      expect(Validators.validateConfirmPassword('', 'StrongPass1'), isNotNull);
      expect(
        Validators.validateConfirmPassword('Mismatch1', 'StrongPass1'),
        isNotNull,
      );
      expect(
        Validators.validateConfirmPassword('StrongPass1', 'StrongPass1'),
        isNull,
      );
    });
  });
}
