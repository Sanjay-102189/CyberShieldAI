import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import '../../../../core/router/route_names.dart';
import '../providers/auth_controller.dart';
import '../providers/auth_state_provider.dart';

/// Temporary authenticated landing screen for Milestone 0.
class HomePlaceholderScreen extends ConsumerWidget {
  const HomePlaceholderScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final user = ref.watch(authStateChangesProvider).valueOrNull;
    final syncState = ref.watch(userProfileSyncProvider);
    final isSyncReady = !syncState.isLoading && !syncState.hasError;

    return Scaffold(
      appBar: AppBar(
        title: const Text('CyberShield AI'),
        actions: [
          IconButton(
            tooltip: 'Sign Out',
            icon: const Icon(Icons.logout),
            onPressed: () async {
              await ref.read(authControllerProvider.notifier).signOut();
            },
          ),
        ],
      ),
      body: Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisAlignment: MainAxisAlignment.center,
            children: [
              const Icon(Icons.verified_user, size: 72),
              const SizedBox(height: 16),
              Text(
                'Authenticated Home',
                style: Theme.of(context).textTheme.headlineMedium,
                textAlign: TextAlign.center,
              ),
              const SizedBox(height: 8),
              Text(
                user?.email ?? user?.uid ?? 'Signed in',
                style: Theme.of(context).textTheme.bodyMedium,
                textAlign: TextAlign.center,
              ),
              if (syncState.isLoading) ...[
                const SizedBox(height: 16),
                const LinearProgressIndicator(),
              ],
              if (syncState.hasError) ...[
                const SizedBox(height: 16),
                Text(
                  'Account setup failed. Please retry before scanning.',
                  style: Theme.of(context).textTheme.bodySmall?.copyWith(
                    color: Theme.of(context).colorScheme.error,
                  ),
                  textAlign: TextAlign.center,
                ),
                const SizedBox(height: 8),
                OutlinedButton(
                  onPressed: () => ref.invalidate(userProfileSyncProvider),
                  child: const Text('Retry Account Setup'),
                ),
              ],
              const SizedBox(height: 24),
              ElevatedButton.icon(
                key: const Key('open_message_scanner_button'),
                onPressed: isSyncReady
                    ? () => context.push(AppRoutes.scanMessage)
                    : null,
                icon: const Icon(Icons.sms_outlined),
                label: const Text('Scan Message'),
              ),
              const SizedBox(height: 12),
              ElevatedButton.icon(
                key: const Key('open_file_scanner_button'),
                onPressed: isSyncReady
                    ? () => context.push(AppRoutes.scanFile)
                    : null,
                icon: const Icon(Icons.upload_file_outlined),
                label: const Text('Scan File'),
              ),
              const SizedBox(height: 12),
              OutlinedButton.icon(
                key: const Key('open_scan_history_button'),
                onPressed: isSyncReady
                    ? () => context.push(AppRoutes.scans)
                    : null,
                icon: const Icon(Icons.history),
                label: const Text('Scan History'),
              ),
              const SizedBox(height: 16),
              TextButton.icon(
                onPressed: () async {
                  await ref.read(authControllerProvider.notifier).signOut();
                },
                icon: const Icon(Icons.logout),
                label: const Text('Sign Out'),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
