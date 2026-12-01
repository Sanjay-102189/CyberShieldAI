import 'dart:async';
import 'package:cybershield_ai/core/router/app_router.dart';
import 'package:cybershield_ai/core/router/route_names.dart';
import 'package:cybershield_ai/features/auth/data/datasources/user_sync_datasource.dart';
import 'package:cybershield_ai/features/auth/domain/entities/auth_user.dart';
import 'package:cybershield_ai/features/auth/presentation/providers/auth_state_provider.dart';
import 'package:cybershield_ai/features/scans/data/repositories/scan_repository_impl.dart';
import 'package:cybershield_ai/features/scans/domain/entities/scan_models.dart';
import 'package:cybershield_ai/features/scans/domain/repositories/scan_repository.dart';
import 'package:dio/dio.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';

class _FakeRouterUserSyncDataSource extends UserSyncDataSource {
  _FakeRouterUserSyncDataSource() : super(Dio());

  @override
  Future<void> syncCurrentUser(AuthUser user) async {}
}

class _FakeRouterScanRepository implements ScanRepository {
  _FakeRouterScanRepository({
    this.onScanMessage,
    this.onGetDetails,
    this.onListScans,
    this.onExplain,
  });

  Future<ScanResult> Function({
    required String message,
    MessageChannel? channel,
    CancelToken? cancelToken,
  })?
  onScanMessage;
  Future<ScanResult> Function(String scanId, {CancelToken? cancelToken})?
  onGetDetails;
  Future<PaginatedScansResult> Function({
    int page,
    int limit,
    String sort,
    ThreatVerdict? verdict,
    ScanType? scanType,
    CancelToken? cancelToken,
  })?
  onListScans;
  Future<AIExplanationResponse> Function(
    String scanId, {
    CancelToken? cancelToken,
  })?
  onExplain;

  @override
  Future<ScanResult> scanMessage({
    required String message,
    MessageChannel? channel,
    CancelToken? cancelToken,
  }) => onScanMessage!(
    message: message,
    channel: channel,
    cancelToken: cancelToken,
  );

  @override
  Future<ScanResult> scanFile({
    required String fileName,
    String? filePath,
    List<int>? bytes,
    required int sizeBytes,
    bool allowHashLookup = false,
    void Function(int sent, int total)? onSendProgress,
    CancelToken? cancelToken,
  }) => throw UnimplementedError();

  @override
  Future<ScanResult> getScanDetails(
    String scanId, {
    CancelToken? cancelToken,
  }) => onGetDetails!(scanId, cancelToken: cancelToken);

  @override
  Future<PaginatedScansResult> listScans({
    int page = 1,
    int limit = 20,
    String sort = 'newest',
    ThreatVerdict? verdict,
    ScanType? scanType,
    CancelToken? cancelToken,
  }) => onListScans!(
    page: page,
    limit: limit,
    sort: sort,
    verdict: verdict,
    scanType: scanType,
    cancelToken: cancelToken,
  );

  @override
  Future<AIExplanationResponse> explainScan(
    String scanId, {
    CancelToken? cancelToken,
  }) => onExplain!(scanId, cancelToken: cancelToken);
}

void main() {
  testWidgets(
    'GoRouter enforces auth + email-verification guards and reacts to auth changes',
    (tester) async {
      final authController = StreamController<AuthUser?>.broadcast();
      addTearDown(authController.close);

      final container = ProviderContainer(
        overrides: [
          authStateChangesProvider.overrideWith((ref) => authController.stream),
          userSyncDataSourceProvider.overrideWithValue(
            _FakeRouterUserSyncDataSource(),
          ),
        ],
      );
      addTearDown(container.dispose);

      final router = container.read(appRouterProvider);
      String currentPath() =>
          router.routerDelegate.currentConfiguration.last.matchedLocation;

      await tester.pumpWidget(
        UncontrolledProviderScope(
          container: container,
          child: MaterialApp.router(routerConfig: router),
        ),
      );
      await tester.pump();

      // Loading state stays on /splash.
      expect(currentPath(), AppRoutes.splash);

      // Unauthenticated state -> /home redirects to /login.
      authController.add(null);
      await tester.pumpAndSettle();
      router.go(AppRoutes.home);
      await tester.pumpAndSettle();
      expect(currentPath(), AppRoutes.login);

      // Register screen is reachable.
      router.push(AppRoutes.register);
      await tester.pumpAndSettle();
      expect(currentPath(), AppRoutes.register);

      // Signed in but UNVERIFIED -> redirected to /verify-email, blocked from /home.
      authController.add(
        const AuthUser(
          uid: 'u1',
          email: 'user@cybershield.ai',
          emailVerified: false,
        ),
      );
      await tester.pumpAndSettle();
      expect(currentPath(), AppRoutes.verifyEmail);

      router.go(AppRoutes.home);
      await tester.pumpAndSettle();
      expect(currentPath(), AppRoutes.verifyEmail);

      // Email verified -> redirected to /home.
      authController.add(
        const AuthUser(
          uid: 'u1',
          email: 'user@cybershield.ai',
          emailVerified: true,
        ),
      );
      await tester.pumpAndSettle();
      expect(currentPath(), AppRoutes.home);
      expect(find.text('Authenticated Home'), findsOneWidget);

      // Verified user accessing /login redirects to /home.
      router.go(AppRoutes.login);
      await tester.pumpAndSettle();
      expect(currentPath(), AppRoutes.home);

      // Signing out returns user to /login.
      authController.add(null);
      await tester.pumpAndSettle();
      expect(currentPath(), AppRoutes.login);
    },
  );

  testWidgets(
    'protects /home/scan-message, /home/scans, /home/scans/:scanId and handles invalid scanId',
    (tester) async {
      const validId = '11111111-2222-4333-8444-555555555555';
      final authController = StreamController<AuthUser?>.broadcast();
      addTearDown(authController.close);

      final repo = _FakeRouterScanRepository(
        onListScans:
            ({
              page = 1,
              limit = 20,
              sort = 'newest',
              verdict,
              scanType,
              cancelToken,
            }) async => const PaginatedScansResult(
              items: [],
              pagination: ScanPagination(
                page: 1,
                limit: 20,
                totalItems: 0,
                totalPages: 1,
                hasNextPage: false,
                hasPreviousPage: false,
              ),
            ),
        onGetDetails: (id, {cancelToken}) async => ScanResult(
          scanId: id,
          scanType: ScanType.message,
          verdict: ThreatVerdict.inconclusive,
          assessmentLevel: AssessmentLevel.insufficientEvidence,
          evidenceSummary: const [],
          appliedRules: const [],
          explanation: 'No indicators.',
          providerStatus: const [],
          createdAt: DateTime.parse('2026-11-30T15:00:00.000Z'),
        ),
      );

      final container = ProviderContainer(
        overrides: [
          authStateChangesProvider.overrideWith((ref) => authController.stream),
          userSyncDataSourceProvider.overrideWithValue(
            _FakeRouterUserSyncDataSource(),
          ),
          scanRepositoryProvider.overrideWithValue(repo),
        ],
      );
      addTearDown(container.dispose);

      final router = container.read(appRouterProvider);
      String currentPath() =>
          router.routerDelegate.currentConfiguration.last.matchedLocation;

      await tester.pumpWidget(
        UncontrolledProviderScope(
          container: container,
          child: MaterialApp.router(routerConfig: router),
        ),
      );
      await tester.pump();

      // Unauthenticated -> protected scan routes redirect to /login.
      authController.add(null);
      await tester.pumpAndSettle();
      for (final path in [
        AppRoutes.scanMessage,
        AppRoutes.scans,
        AppRoutes.scanDetailPath(validId),
      ]) {
        router.go(path);
        await tester.pumpAndSettle();
        expect(currentPath(), AppRoutes.login);
      }

      // Unverified -> protected scan routes redirect to /verify-email.
      authController.add(
        const AuthUser(
          uid: 'u1',
          email: 'user@cybershield.ai',
          emailVerified: false,
        ),
      );
      await tester.pumpAndSettle();
      for (final path in [
        AppRoutes.scanMessage,
        AppRoutes.scans,
        AppRoutes.scanDetailPath(validId),
      ]) {
        router.go(path);
        await tester.pumpAndSettle();
        expect(currentPath(), AppRoutes.verifyEmail);
      }

      // Verified -> invalid scanId renders safe fallback without crashing.
      authController.add(
        const AuthUser(
          uid: 'u1',
          email: 'user@cybershield.ai',
          emailVerified: true,
        ),
      );
      await tester.pumpAndSettle();
      router.go('/home/scans/not-a-valid-uuid');
      await tester.pumpAndSettle();
      expect(find.text('Invalid scan ID.'), findsOneWidget);
    },
  );

  testWidgets(
    'navigates Home -> Scanner -> Detail -> AI Explanation and Home -> History -> Detail -> Back',
    (tester) async {
      const validId = '11111111-2222-4333-8444-555555555555';
      final authController = StreamController<AuthUser?>.broadcast();
      addTearDown(authController.close);

      final scanCompleter = Completer<ScanResult>();
      var cancelScanNext = false;

      final repo = _FakeRouterScanRepository(
        onScanMessage: ({required message, channel, cancelToken}) {
          if (cancelScanNext) {
            return scanCompleter.future;
          }
          return Future.value(
            ScanResult(
              scanId: validId,
              scanType: ScanType.message,
              verdict: ThreatVerdict.malicious,
              assessmentLevel: AssessmentLevel.lowCoverage,
              messageSummary: const MessageSummary(
                channel: MessageChannel.sms,
                characterLength: 24,
                extractedUrlCount: 0,
                scannedUrlCount: 0,
                malformedOrBlockedUrlCount: 0,
                detectedCategories: ['CREDENTIAL_REQUEST'],
              ),
              evidenceSummary: const [],
              appliedRules: const [],
              explanation: 'Malicious phishing message.',
              providerStatus: const [],
              createdAt: DateTime.parse('2026-11-30T15:00:00.000Z'),
              persisted: true,
            ),
          );
        },
        onGetDetails: (id, {cancelToken}) async => ScanResult(
          scanId: id,
          scanType: ScanType.message,
          verdict: ThreatVerdict.malicious,
          assessmentLevel: AssessmentLevel.lowCoverage,
          messageSummary: const MessageSummary(
            channel: MessageChannel.sms,
            characterLength: 24,
            extractedUrlCount: 0,
            scannedUrlCount: 0,
            malformedOrBlockedUrlCount: 0,
            detectedCategories: ['CREDENTIAL_REQUEST'],
          ),
          evidenceSummary: const [],
          appliedRules: const [],
          explanation: 'Malicious phishing message.',
          providerStatus: const [],
          createdAt: DateTime.parse('2026-11-30T15:00:00.000Z'),
          evidenceAvailable: true,
          evidenceRetentionExpired: false,
        ),
        onExplain: (id, {cancelToken}) async => AIExplanationResponse(
          scanId: id,
          verdict: ThreatVerdict.malicious,
          riskLevel: RiskLevel.high,
          generatedBy: 'ai',
          providerName: 'gemini',
          generatedAt: DateTime.parse('2026-11-30T15:01:00.000Z'),
          explanation: const AIExplanationStructured(
            summary: 'AI confirmed phishing indicators.',
            keyFindings: ['Credential request detected.'],
            recommendedActions: ['Do not reply.'],
            limitations: 'Summary reflects retained telemetry.',
          ),
        ),
        onListScans:
            ({
              page = 1,
              limit = 20,
              sort = 'newest',
              verdict,
              scanType,
              cancelToken,
            }) async => PaginatedScansResult(
              items: [
                ScanHistoryItem(
                  scanId: validId,
                  scanType: ScanType.message,
                  verdict: ThreatVerdict.malicious,
                  assessmentLevel: AssessmentLevel.lowCoverage,
                  messageSummary: const MessageSummary(
                    channel: MessageChannel.sms,
                    characterLength: 24,
                    extractedUrlCount: 0,
                    scannedUrlCount: 0,
                    malformedOrBlockedUrlCount: 0,
                    detectedCategories: ['CREDENTIAL_REQUEST'],
                  ),
                  evidenceCount: 0,
                  createdAt: DateTime.parse('2026-11-30T15:00:00.000Z'),
                  expiresAt: DateTime.parse('2027-02-28T15:00:00.000Z'),
                ),
              ],
              pagination: const ScanPagination(
                page: 1,
                limit: 20,
                totalItems: 1,
                totalPages: 1,
                hasNextPage: false,
                hasPreviousPage: false,
              ),
            ),
      );

      final container = ProviderContainer(
        overrides: [
          authStateChangesProvider.overrideWith((ref) => authController.stream),
          userSyncDataSourceProvider.overrideWithValue(
            _FakeRouterUserSyncDataSource(),
          ),
          scanRepositoryProvider.overrideWithValue(repo),
        ],
      );
      addTearDown(container.dispose);

      final router = container.read(appRouterProvider);
      await tester.pumpWidget(
        UncontrolledProviderScope(
          container: container,
          child: MaterialApp.router(routerConfig: router),
        ),
      );

      authController.add(
        const AuthUser(
          uid: 'u1',
          email: 'user@cybershield.ai',
          emailVerified: true,
        ),
      );
      await tester.pumpAndSettle();

      // 1. Home -> Message Scanner -> cancel does NOT navigate
      await tester.tap(find.byKey(const Key('open_message_scanner_button')));
      await tester.pumpAndSettle();
      expect(find.text('Message Scanner'), findsOneWidget);

      cancelScanNext = true;
      await tester.enterText(
        find.byKey(const Key('message_scan_input')),
        'Slow scan',
      );
      await tester.tap(find.byKey(const Key('analyze_message_button')));
      await tester.pump();
      await tester.tap(find.byKey(const Key('cancel_scan_button')));
      await tester.pump();
      expect(find.text('Scan cancelled.'), findsOneWidget);
      expect(find.text('Scan Details'), findsNothing);

      // 2. Successful scan -> Detail -> AI Explanation -> Back to Scanner -> Back to Home
      cancelScanNext = false;
      await tester.tap(find.byKey(const Key('analyze_message_button')));
      await tester.pumpAndSettle();
      expect(find.text('Scan Details'), findsOneWidget);

      await tester.tap(find.byKey(const Key('explain_scan_button')));
      await tester.pumpAndSettle();
      expect(find.text('AI confirmed phishing indicators.'), findsOneWidget);

      await tester.pageBack();
      await tester.pumpAndSettle();
      expect(find.text('Message Scanner'), findsOneWidget);

      await tester.pageBack();
      await tester.pumpAndSettle();
      expect(find.text('Authenticated Home'), findsOneWidget);

      // 3. Home -> Scan History -> Detail -> Back
      await tester.tap(find.byKey(const Key('open_scan_history_button')));
      await tester.pumpAndSettle();
      expect(find.text('Scan History'), findsOneWidget);

      await tester.tap(find.text('MESSAGE • MALICIOUS'));
      await tester.pumpAndSettle();
      expect(find.text('Scan Details'), findsOneWidget);

      await tester.pageBack();
      await tester.pumpAndSettle();
      expect(find.text('Scan History'), findsOneWidget);

      // 4. Home -> Scan File -> Back
      await tester.pageBack();
      await tester.pumpAndSettle();
      expect(find.text('Authenticated Home'), findsOneWidget);

      await tester.tap(find.byKey(const Key('open_file_scanner_button')));
      await tester.pumpAndSettle();
      expect(find.text('Scan File & Document'), findsOneWidget);
    },
  );
}
