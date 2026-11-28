import 'dart:async';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import '../../../../core/router/route_names.dart';
import '../providers/auth_state_provider.dart';

class SplashScreen extends ConsumerStatefulWidget {
  const SplashScreen({super.key});

  @override
  ConsumerState<SplashScreen> createState() => _SplashScreenState();
}

class _SplashScreenState extends ConsumerState<SplashScreen> {
  Timer? _timer;
  bool _minDurationElapsed = false;

  @override
  void initState() {
    super.initState();

    _timer = Timer(
      const Duration(seconds: 3),
      () {
        if (!mounted) return;
        _minDurationElapsed = true;
        _tryNavigateToWelcome();
      },
    );
  }

  void _tryNavigateToWelcome() {
    if (!mounted || !_minDurationElapsed) return;
    final authState = ref.read(authStateChangesProvider);
    if (authState.isLoading && !authState.hasValue) return;
    if (authState.valueOrNull == null) {
      context.go(AppRoutes.welcome);
    }
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    ref.listen(authStateChangesProvider, (_, next) {
      if (_minDurationElapsed &&
          !(next.isLoading && !next.hasValue) &&
          next.valueOrNull == null) {
        _tryNavigateToWelcome();
      }
    });
    return Scaffold(
      backgroundColor: Colors.blue.shade900,
      body: const Center(
        child: Column(
          mainAxisAlignment: MainAxisAlignment.center,
          children: [
            Icon(
              Icons.security,
              color: Colors.white,
              size: 90,
            ),
            SizedBox(height: 20),
            Text(
              "CyberShield AI",
              style: TextStyle(
                color: Colors.white,
                fontSize: 30,
                fontWeight: FontWeight.bold,
              ),
            ),
            SizedBox(height: 10),
            Text(
              "AI Powered Cyber Threat Analyzer",
              style: TextStyle(
                color: Colors.white70,
                fontSize: 16,
              ),
            ),
          ],
        ),
      ),
    );
  }
}