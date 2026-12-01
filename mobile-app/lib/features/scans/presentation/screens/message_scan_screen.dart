import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import '../../../../core/constants/app_colors.dart';
import '../../../../core/constants/app_spacing.dart';
import '../../../../core/router/route_names.dart';
import '../../domain/entities/scan_models.dart';
import '../providers/message_scan_controller.dart';
import '../widgets/channel_selector.dart';
import '../widgets/message_input_card.dart';

class MessageScanScreen extends ConsumerStatefulWidget {
  const MessageScanScreen({super.key});

  @override
  ConsumerState<MessageScanScreen> createState() => _MessageScanScreenState();
}

class _MessageScanScreenState extends ConsumerState<MessageScanScreen> {
  final TextEditingController _textController = TextEditingController();
  int _characterCount = 0;
  bool _isNavigating = false;

  @override
  void dispose() {
    _textController.dispose();
    super.dispose();
  }

  Future<void> _handleAnalyze() async {
    if (_isNavigating) return;

    final ok = await ref
        .read(messageScanControllerProvider.notifier)
        .scanMessage(_textController.text);
    if (!mounted || !ok) return;

    final state = ref.read(messageScanControllerProvider);
    final result = state.result;
    if (result == null || state.isCancelled) return;

    final router = GoRouter.maybeOf(context);
    if (router == null) return;

    if (result.persisted == false) {
      return;
    }

    if (!AppRoutes.isValidScanId(result.scanId)) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('Invalid scan ID returned by server.')),
      );
      return;
    }

    _isNavigating = true;
    try {
      await router.push(AppRoutes.scanDetailPath(result.scanId));
    } finally {
      if (mounted) {
        _isNavigating = false;
      }
    }
  }

  void _handleClear() {
    _textController.clear();
    setState(() {
      _characterCount = 0;
    });
    ref.read(messageScanControllerProvider.notifier).reset();
  }

  @override
  Widget build(BuildContext context) {
    final state = ref.watch(messageScanControllerProvider);
    final controller = ref.read(messageScanControllerProvider.notifier);
    final theme = Theme.of(context);

    return Scaffold(
      appBar: AppBar(title: const Text('Message Scanner')),
      body: SafeArea(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(AppSpacing.md),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Text(
                'Message Channel',
                style: theme.textTheme.titleSmall?.copyWith(
                  fontWeight: FontWeight.w600,
                ),
              ),
              const SizedBox(height: AppSpacing.sm),
              ChannelSelector(
                selectedChannel: state.selectedChannel,
                enabled: !state.isLoading,
                onChanged: controller.setChannel,
              ),
              const SizedBox(height: AppSpacing.md),
              MessageInputCard(
                controller: _textController,
                characterCount: _characterCount,
                validationError: state.validationError,
                enabled: !state.isLoading,
                onChanged: (value) {
                  setState(() {
                    _characterCount = value.length;
                  });
                },
                onClear: _handleClear,
              ),
              const SizedBox(height: AppSpacing.md),
              if (state.isLoading) ...[
                const LinearProgressIndicator(),
                const SizedBox(height: AppSpacing.sm),
                OutlinedButton.icon(
                  key: const Key('cancel_scan_button'),
                  onPressed: controller.cancelScan,
                  icon: const Icon(Icons.close),
                  label: const Text('Cancel Scan'),
                ),
              ] else
                ElevatedButton.icon(
                  key: const Key('analyze_message_button'),
                  onPressed: _handleAnalyze,
                  icon: const Icon(Icons.shield_outlined),
                  label: const Text('Analyze Message'),
                ),
              if (state.isCancelled) ...[
                const SizedBox(height: AppSpacing.md),
                _StatusBanner(
                  icon: Icons.info_outline,
                  color: AppColors.textSecondary,
                  message: 'Scan cancelled.',
                  actionLabel: 'Retry',
                  onAction: _handleAnalyze,
                ),
              ],
              if (state.failure != null) ...[
                const SizedBox(height: AppSpacing.md),
                _StatusBanner(
                  icon: Icons.error_outline,
                  color: AppColors.threatCritical,
                  message: state.failure!.message,
                  actionLabel: 'Retry',
                  onAction: _handleAnalyze,
                ),
              ],
              if (state.persistenceWarning != null) ...[
                const SizedBox(height: AppSpacing.md),
                _StatusBanner(
                  icon: Icons.warning_amber_rounded,
                  color: AppColors.threatMedium,
                  message: state.persistenceWarning!,
                ),
              ],
              if (state.result != null) ...[
                const SizedBox(height: AppSpacing.md),
                _ScanResultCard(result: state.result!),
              ],
            ],
          ),
        ),
      ),
    );
  }
}

class _StatusBanner extends StatelessWidget {
  const _StatusBanner({
    required this.icon,
    required this.color,
    required this.message,
    this.actionLabel,
    this.onAction,
  });

  final IconData icon;
  final Color color;
  final String message;
  final String? actionLabel;
  final VoidCallback? onAction;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.all(AppSpacing.md),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.1),
        borderRadius: BorderRadius.circular(AppSpacing.radiusMd),
        border: Border.all(color: color.withValues(alpha: 0.4)),
      ),
      child: Row(
        children: [
          Icon(icon, color: color),
          const SizedBox(width: AppSpacing.sm),
          Expanded(child: Text(message)),
          if (actionLabel != null && onAction != null)
            TextButton(onPressed: onAction, child: Text(actionLabel!)),
        ],
      ),
    );
  }
}

class _ScanResultCard extends StatelessWidget {
  const _ScanResultCard({required this.result});

  final ScanResult result;

  Color _verdictColor(ThreatVerdict verdict) {
    switch (verdict) {
      case ThreatVerdict.safe:
        return AppColors.threatSafe;
      case ThreatVerdict.suspicious:
        return AppColors.threatMedium;
      case ThreatVerdict.malicious:
        return AppColors.threatCritical;
      case ThreatVerdict.inconclusive:
        return AppColors.textSecondary;
    }
  }

  IconData _verdictIcon(ThreatVerdict verdict) {
    switch (verdict) {
      case ThreatVerdict.safe:
        return Icons.verified_user;
      case ThreatVerdict.suspicious:
        return Icons.warning_amber_rounded;
      case ThreatVerdict.malicious:
        return Icons.gpp_bad;
      case ThreatVerdict.inconclusive:
        return Icons.help_outline;
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final color = _verdictColor(result.verdict);
    final summary = result.messageSummary;

    return Card(
      key: const Key('message_scan_result_card'),
      elevation: 0,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(AppSpacing.radiusMd),
        side: BorderSide(color: color.withValues(alpha: 0.5), width: 1.5),
      ),
      child: Padding(
        padding: const EdgeInsets.all(AppSpacing.md),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              children: [
                Icon(_verdictIcon(result.verdict), color: color, size: 28),
                const SizedBox(width: AppSpacing.sm),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        result.verdict.value,
                        style: theme.textTheme.titleMedium?.copyWith(
                          color: color,
                          fontWeight: FontWeight.bold,
                        ),
                      ),
                      Text(
                        'Coverage: ${result.assessmentLevel.value}',
                        style: theme.textTheme.bodySmall?.copyWith(
                          color: AppColors.textSecondary,
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ),
            const SizedBox(height: AppSpacing.md),
            Text(result.explanation, style: theme.textTheme.bodyMedium),
            if (summary != null) ...[
              const SizedBox(height: AppSpacing.md),
              Wrap(
                spacing: AppSpacing.sm,
                runSpacing: AppSpacing.xs,
                children: [
                  Chip(label: Text('Channel: ${summary.channel.value}')),
                  Chip(
                    label: Text(
                      'URLs Scanned: ${summary.scannedUrlCount}/${summary.extractedUrlCount}',
                    ),
                  ),
                  for (final category in summary.detectedCategories)
                    Chip(label: Text(category)),
                ],
              ),
            ],
            if (result.evidenceSummary.isNotEmpty) ...[
              const SizedBox(height: AppSpacing.md),
              Text(
                'Findings',
                style: theme.textTheme.titleSmall?.copyWith(
                  fontWeight: FontWeight.w600,
                ),
              ),
              const SizedBox(height: AppSpacing.xs),
              for (final ev in result.evidenceSummary)
                Padding(
                  padding: const EdgeInsets.only(bottom: AppSpacing.xs),
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      const Text('• '),
                      Expanded(child: Text(ev.explanation)),
                    ],
                  ),
                ),
            ],
          ],
        ),
      ),
    );
  }
}
