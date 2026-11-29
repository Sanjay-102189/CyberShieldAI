import 'package:flutter/foundation.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import '../../features/auth/presentation/providers/auth_state_provider.dart';
import '../../features/auth/presentation/screens/forgot_password_screen.dart';
import '../../features/auth/presentation/screens/home_placeholder_screen.dart';
import '../../features/auth/presentation/screens/login_screen.dart';
import '../../features/auth/presentation/screens/register_screen.dart';
import '../../features/auth/presentation/screens/splash_screen.dart';
import '../../features/auth/presentation/screens/verify_email_screen.dart';
import '../../features/auth/presentation/screens/welcome_screen.dart';
import 'auth_guard.dart';
import 'route_names.dart';

/// Listens to Riverpod auth state changes and notifies GoRouter to re-run redirect.
class RouterRefreshNotifier extends ChangeNotifier {
  RouterRefreshNotifier(Ref ref) {
    _subscription = ref.listen(authStateChangesProvider, (_, _) {
      notifyListeners();
    });
  }

  late final ProviderSubscription<dynamic> _subscription;

  @override
  void dispose() {
    _subscription.close();
    super.dispose();
  }
}

final routerRefreshNotifierProvider = Provider<RouterRefreshNotifier>((ref) {
  final notifier = RouterRefreshNotifier(ref);
  ref.onDispose(notifier.dispose);
  return notifier;
});

/// Centralized GoRouter configuration with Firebase Auth redirect guards.
final appRouterProvider = Provider<GoRouter>((ref) {
  final refreshNotifier = ref.watch(routerRefreshNotifierProvider);

  return GoRouter(
    initialLocation: AppRoutes.splash,
    refreshListenable: refreshNotifier,
    redirect: (context, state) {
      final authState = ref.read(authStateChangesProvider);

      final bool? isAuthenticated;
      final bool isEmailVerified;
      final bool hasAuthError = authState.hasError;
      if (authState.isLoading && !authState.hasValue) {
        isAuthenticated = null;
        isEmailVerified = false;
      } else if (hasAuthError) {
        isAuthenticated = false;
        isEmailVerified = false;
      } else {
        final user = authState.valueOrNull;
        isAuthenticated = user != null;
        isEmailVerified = user?.emailVerified ?? false;
      }

      return authRedirect(
        isAuthenticated: isAuthenticated,
        isEmailVerified: isEmailVerified,
        hasAuthError: hasAuthError,
        matchedLocation: state.matchedLocation,
        queryParameters: state.uri.queryParameters,
      );
    },
    routes: [
      GoRoute(
        path: AppRoutes.splash,
        name: AppRoutes.splashName,
        builder: (context, state) => const SplashScreen(),
      ),
      GoRoute(
        path: AppRoutes.welcome,
        name: AppRoutes.welcomeName,
        builder: (context, state) => const WelcomeScreen(),
      ),
      GoRoute(
        path: AppRoutes.login,
        name: AppRoutes.loginName,
        builder: (context, state) => LoginScreen(
          hasSessionError: state.uri.queryParameters['authError'] == '1',
        ),
      ),
      GoRoute(
        path: AppRoutes.register,
        name: AppRoutes.registerName,
        builder: (context, state) => const RegisterScreen(),
      ),
      GoRoute(
        path: AppRoutes.forgotPassword,
        name: AppRoutes.forgotPasswordName,
        builder: (context, state) => const ForgotPasswordScreen(),
      ),
      GoRoute(
        path: AppRoutes.verifyEmail,
        name: AppRoutes.verifyEmailName,
        builder: (context, state) => const VerifyEmailScreen(),
      ),
      GoRoute(
        path: AppRoutes.home,
        name: AppRoutes.homeName,
        builder: (context, state) => const HomePlaceholderScreen(),
      ),
    ],
  );
});
