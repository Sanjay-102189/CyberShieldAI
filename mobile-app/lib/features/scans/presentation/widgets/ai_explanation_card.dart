import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import '../../../../core/constants/app_colors.dart';
import '../../../../core/constants/app_spacing.dart';
import '../../domain/entities/scan_models.dart';
import '../providers/ai_explanation_controller.dart';

class AIExplanationCard extends ConsumerWidget {
  const AIExplanationCard({super.key, required this.scanId});

  final String scanId;

  Color _riskColor(RiskLevel risk) {
    switch (risk) {
      case RiskLevel.low:
        return AppColors.threatSafe;
      case RiskLevel.medium:
        return AppColors.threatMedium;
      case RiskLevel.high:
        return AppColors.threatCritical;
      case RiskLevel.unknown:
        return AppColors.textSecondary;
    }
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final state = ref.watch(aiExplanationControllerProvider(scanId));
    final controller = ref.read(
      aiExplanationControllerProvider(scanId).notifier,
    );
    final theme = Theme.of(context);
    final response = state.response;

    return Card(
      key: const Key('ai_explanation_card'),
      elevation: 0,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(AppSpacing.radiusMd),
        side: const BorderSide(color: AppColors.borderLight),
      ),
      child: Padding(
        padding: const EdgeInsets.all(AppSpacing.md),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              children: [
                const Icon(Icons.auto_awesome, color: AppColors.accentDim),
                const SizedBox(width: AppSpacing.sm),
                Expanded(
                  child: Text(
                    'AI Security Explanation',
                    style: theme.textTheme.titleSmall?.copyWith(
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                ),
                if (response != null)
                  Chip(
                    label: Text(
                      response.generatedBy == 'fallback'
                          ? 'Fallback (${response.providerName})'
                          : 'Provider: ${response.providerName}',
                    ),
                  ),
              ],
            ),
            const SizedBox(height: AppSpacing.sm),
            if (state.isLoading) ...[
              const LinearProgressIndicator(),
              const SizedBox(height: AppSpacing.sm),
              OutlinedButton.icon(
                key: const Key('cancel_explain_button'),
                onPressed: controller.cancel,
                icon: const Icon(Icons.close),
                label: const Text('Cancel Explanation'),
              ),
            ] else if (response == null) ...[
              if (state.failure != null) ...[
                Text(
                  state.failure!.message,
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: AppColors.threatCritical,
                  ),
                ),
                const SizedBox(height: AppSpacing.sm),
              ] else if (state.isCancelled) ...[
                Text(
                  'Explanation request cancelled.',
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: AppColors.textSecondary,
                  ),
                ),
                const SizedBox(height: AppSpacing.sm),
              ],
              OutlinedButton.icon(
                key: const Key('explain_scan_button'),
                onPressed: controller.explainScan,
                icon: const Icon(Icons.psychology_outlined),
                label: Text(
                  state.failure != null || state.isCancelled
                      ? 'Retry AI Explanation'
                      : 'Explain with AI',
                ),
              ),
            ] else ...[
              Row(
                children: [
                  Chip(
                    label: Text('Risk: ${response.riskLevel.value}'),
                    backgroundColor: _riskColor(
                      response.riskLevel,
                    ).withValues(alpha: 0.15),
                  ),
                  const SizedBox(width: AppSpacing.sm),
                  Chip(label: Text('Verdict: ${response.verdict.value}')),
                ],
              ),
              const SizedBox(height: AppSpacing.sm),
              Text(
                response.explanation.summary,
                style: theme.textTheme.bodyMedium,
              ),
              if (response.explanation.keyFindings.isNotEmpty) ...[
                const SizedBox(height: AppSpacing.md),
                Text(
                  'Key Findings',
                  style: theme.textTheme.titleSmall?.copyWith(
                    fontWeight: FontWeight.w600,
                  ),
                ),
                const SizedBox(height: AppSpacing.xs),
                for (final item in response.explanation.keyFindings)
                  Padding(
                    padding: const EdgeInsets.only(bottom: AppSpacing.xs),
                    child: Row(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        const Text('• '),
                        Expanded(child: Text(item)),
                      ],
                    ),
                  ),
              ],
              if (response.explanation.recommendedActions.isNotEmpty) ...[
                const SizedBox(height: AppSpacing.md),
                Text(
                  'Recommended Actions',
                  style: theme.textTheme.titleSmall?.copyWith(
                    fontWeight: FontWeight.w600,
                  ),
                ),
                const SizedBox(height: AppSpacing.xs),
                for (final action in response.explanation.recommendedActions)
                  Padding(
                    padding: const EdgeInsets.only(bottom: AppSpacing.xs),
                    child: Row(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        const Text('• '),
                        Expanded(child: Text(action)),
                      ],
                    ),
                  ),
              ],
              const SizedBox(height: AppSpacing.md),
              Text(
                'Limitations: ${response.explanation.limitations}',
                style: theme.textTheme.bodySmall?.copyWith(
                  color: AppColors.textSecondary,
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }
}
