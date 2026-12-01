import 'package:flutter_dotenv/flutter_dotenv.dart';

/// Non-secret client configuration loaded from `--dart-define` or `.env`.
/// Never store API keys or backend credentials in client `.env` files.
class AppConfig {
  const AppConfig._();

  static const String _defaultApiBaseUrl = 'http://10.0.2.2:5000';
  static const String _dartDefineApiBaseUrl = String.fromEnvironment(
    'API_BASE_URL',
  );

  static String resolveApiBaseUrl({
    String dartDefineValue = _dartDefineApiBaseUrl,
    bool isDotenvInitialized = false,
    String? dotenvValue,
  }) {
    final defined = dartDefineValue.trim();
    if (defined.isNotEmpty) {
      return defined.replaceFirst(RegExp(r'/+$'), '');
    }

    if (isDotenvInitialized) {
      final configured = dotenvValue?.trim();
      if (configured != null && configured.isNotEmpty) {
        return configured.replaceFirst(RegExp(r'/+$'), '');
      }
    }

    return _defaultApiBaseUrl;
  }

  static String get apiBaseUrl {
    return resolveApiBaseUrl(
      isDotenvInitialized: dotenv.isInitialized,
      dotenvValue: dotenv.isInitialized ? dotenv.env['API_BASE_URL'] : null,
    );
  }
}
