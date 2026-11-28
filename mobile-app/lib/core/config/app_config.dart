import 'package:flutter_dotenv/flutter_dotenv.dart';

/// Non-secret client configuration loaded from `.env` when present.
/// Never store API keys or backend credentials in client `.env` files.
class AppConfig {
  const AppConfig._();

  static const String _defaultApiBaseUrl = 'http://10.0.2.2:3000/api/v1';

  static String get apiBaseUrl {
    if (!dotenv.isInitialized) return _defaultApiBaseUrl;
    final configured = dotenv.env['API_BASE_URL']?.trim();
    if (configured == null || configured.isEmpty) return _defaultApiBaseUrl;
    return configured;
  }
}
