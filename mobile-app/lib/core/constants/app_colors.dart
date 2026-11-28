import 'package:flutter/material.dart';

/// Centralized color palette for CyberShield AI.
class AppColors {
  const AppColors._();

  // Primary — Deep Navy (trust, security)
  static const Color primary = Color(0xFF0D1B2A);
  static const Color primaryVariant = Color(0xFF1B2E42);

  // Accent — Electric Cyan (AI, technology)
  static const Color accent = Color(0xFF00D4FF);
  static const Color accentDim = Color(0xFF0099CC);

  // Threat Level Colors (semantic)
  static const Color threatSafe = Color(0xFF00C853);
  static const Color threatLow = Color(0xFF64DD17);
  static const Color threatMedium = Color(0xFFFFAB00);
  static const Color threatHigh = Color(0xFFFF6D00);
  static const Color threatCritical = Color(0xFFD50000);

  // Neutrals
  static const Color surfaceLight = Color(0xFFF5F7FA);
  static const Color surfaceDark = Color(0xFF1A2332);
  static const Color cardLight = Color(0xFFFFFFFF);
  static const Color cardDark = Color(0xFF1E293B);
  static const Color borderLight = Color(0xFFE2E8F0);
  static const Color borderDark = Color(0xFF2D3748);

  // Text
  static const Color textPrimary = Color(0xFF0D1B2A);
  static const Color textSecondary = Color(0xFF64748B);
  static const Color textOnDark = Color(0xFFFFFFFF);
  static const Color textOnDarkSecondary = Color(0xFFB0BEC5);
}
