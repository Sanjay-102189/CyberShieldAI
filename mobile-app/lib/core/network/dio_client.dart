import 'package:dio/dio.dart';
import 'package:firebase_auth/firebase_auth.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import '../../features/auth/presentation/providers/auth_state_provider.dart';
import '../config/app_config.dart';
import 'auth_interceptor.dart';

/// Builds a configured Dio instance with Firebase ID token injection.
Dio createDioClient({
  required FirebaseAuth firebaseAuth,
  String? baseUrl,
  HttpClientAdapter? adapter,
}) {
  final effectiveBaseUrl = baseUrl ?? AppConfig.apiBaseUrl;

  final baseOptions = BaseOptions(
    baseUrl: effectiveBaseUrl,
    connectTimeout: const Duration(seconds: 15),
    receiveTimeout: const Duration(seconds: 30),
    sendTimeout: const Duration(seconds: 30),
    headers: const {
      'Accept': 'application/json',
      'Content-Type': 'application/json',
    },
  );

  final dio = Dio(baseOptions);
  final retryDio = Dio(baseOptions);

  if (adapter != null) {
    dio.httpClientAdapter = adapter;
    retryDio.httpClientAdapter = adapter;
  }

  dio.interceptors.add(
    AuthInterceptor(
      getIdToken: ({bool forceRefresh = false}) async {
        final user = firebaseAuth.currentUser;
        if (user == null) return null;
        return user.getIdToken(forceRefresh);
      },
      retryClient: retryDio,
    ),
  );

  return dio;
}

/// Provides the shared authenticated Dio client.
final dioProvider = Provider<Dio>((ref) {
  final firebaseAuth = ref.watch(firebaseAuthProvider);
  return createDioClient(firebaseAuth: firebaseAuth);
});
