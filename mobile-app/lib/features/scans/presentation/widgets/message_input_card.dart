import 'package:flutter/material.dart';
import '../../../../core/constants/app_colors.dart';
import '../../../../core/constants/app_spacing.dart';
import '../providers/message_scan_controller.dart';

class MessageInputCard extends StatelessWidget {
  const MessageInputCard({
    super.key,
    required this.controller,
    required this.characterCount,
    this.validationError,
    this.enabled = true,
    this.onChanged,
    this.onClear,
  });

  final TextEditingController controller;
  final int characterCount;
  final String? validationError;
  final bool enabled;
  final ValueChanged<String>? onChanged;
  final VoidCallback? onClear;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final isOverLimit = characterCount > maxMessageScanLength;

    return Card(
      elevation: 0,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(AppSpacing.radiusMd),
        side: BorderSide(
          color: validationError != null || isOverLimit
              ? AppColors.threatCritical
              : AppColors.borderLight,
        ),
      ),
      child: Padding(
        padding: const EdgeInsets.all(AppSpacing.md),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: [
                Text(
                  'Suspicious Message',
                  style: theme.textTheme.titleSmall?.copyWith(
                    fontWeight: FontWeight.w600,
                  ),
                ),
                if (controller.text.isNotEmpty && enabled)
                  TextButton.icon(
                    onPressed: onClear,
                    icon: const Icon(Icons.clear, size: 16),
                    label: const Text('Clear'),
                  ),
              ],
            ),
            const SizedBox(height: AppSpacing.sm),
            TextField(
              key: const Key('message_scan_input'),
              controller: controller,
              enabled: enabled,
              minLines: 4,
              maxLines: 8,
              maxLength: maxMessageScanLength,
              onChanged: onChanged,
              decoration: InputDecoration(
                hintText:
                    'Paste an SMS, email, or chat message to check for phishing and unsafe links...',
                errorText: validationError,
                counterText: '$characterCount / $maxMessageScanLength',
                counterStyle: theme.textTheme.bodySmall?.copyWith(
                  color: isOverLimit
                      ? AppColors.threatCritical
                      : AppColors.textSecondary,
                ),
                border: const OutlineInputBorder(),
              ),
            ),
            const SizedBox(height: AppSpacing.xs),
            Row(
              children: [
                const Icon(
                  Icons.lock_outline,
                  size: 14,
                  color: AppColors.textSecondary,
                ),
                const SizedBox(width: AppSpacing.xs),
                Expanded(
                  child: Text(
                    'Analyzed in memory only. Original message text is never saved.',
                    style: theme.textTheme.bodySmall?.copyWith(
                      color: AppColors.textSecondary,
                    ),
                  ),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}
