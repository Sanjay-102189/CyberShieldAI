import 'package:cybershield_ai/core/config/app_config.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('AppConfig.resolveApiBaseUrl', () {
    test('returns default emulator URL on port 5000 without /api/v1', () {
      expect(AppConfig.apiBaseUrl, 'http://10.0.2.2:5000');
      expect(AppConfig.apiBaseUrl.endsWith('/api/v1'), isFalse);
    });

    test(
      'gives non-empty dart-define highest precedence over dotenv and default',
      () {
        final resolved = AppConfig.resolveApiBaseUrl(
          dartDefineValue: ' http://127.0.0.1:5000/ ',
          isDotenvInitialized: true,
          dotenvValue: 'http://10.0.2.2:9999',
        );
        expect(resolved, 'http://127.0.0.1:5000');
      },
    );

    test(
      'falls back to dotenv when dart-define is empty and dotenv is initialized',
      () {
        final resolved = AppConfig.resolveApiBaseUrl(
          dartDefineValue: '   ',
          isDotenvInitialized: true,
          dotenvValue: 'http://192.168.1.50:5000/',
        );
        expect(resolved, 'http://192.168.1.50:5000');
      },
    );

    test(
      'ignores dotenv when not initialized or empty and returns default',
      () {
        expect(
          AppConfig.resolveApiBaseUrl(
            dartDefineValue: '',
            isDotenvInitialized: false,
            dotenvValue: 'http://192.168.1.50:5000',
          ),
          'http://10.0.2.2:5000',
        );
        expect(
          AppConfig.resolveApiBaseUrl(
            dartDefineValue: '',
            isDotenvInitialized: true,
            dotenvValue: '   ',
          ),
          'http://10.0.2.2:5000',
        );
      },
    );
  });
}
