/// Centralized route names and paths for GoRouter.
class AppRoutes {
  const AppRoutes._();

  static const String splash = '/splash';
  static const String welcome = '/welcome';
  static const String login = '/login';
  static const String register = '/register';
  static const String forgotPassword = '/forgot-password';
  static const String verifyEmail = '/verify-email';
  static const String home = '/home';
  static const String scanMessage = '/home/scan-message';
  static const String scanFile = '/home/scan-file';
  static const String scans = '/home/scans';
  static const String scanDetail = '/home/scans/:scanId';

  static const String splashName = 'splash';
  static const String welcomeName = 'welcome';
  static const String loginName = 'login';
  static const String registerName = 'register';
  static const String forgotPasswordName = 'forgot-password';
  static const String verifyEmailName = 'verify-email';
  static const String homeName = 'home';
  static const String scanMessageName = 'scan-message';
  static const String scanFileName = 'scan-file';
  static const String scansName = 'scans';
  static const String scanDetailName = 'scan-detail';

  static final RegExp _uuidV4Regex = RegExp(
    r'^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$',
    caseSensitive: false,
  );

  static bool isValidScanId(String scanId) {
    return _uuidV4Regex.hasMatch(scanId.trim());
  }

  static String scanDetailPath(String scanId) {
    return '/home/scans/${Uri.encodeComponent(scanId.trim())}';
  }
}
