import 'package:flutter/material.dart';
import '../../../../core/constants/app_colors.dart';
import '../../../../core/constants/app_spacing.dart';
import '../../domain/entities/scan_models.dart';

class ChannelSelector extends StatelessWidget {
  const ChannelSelector({
    super.key,
    required this.selectedChannel,
    required this.onChanged,
    this.enabled = true,
  });

  final MessageChannel selectedChannel;
  final ValueChanged<MessageChannel> onChanged;
  final bool enabled;

  static String labelFor(MessageChannel channel) {
    switch (channel) {
      case MessageChannel.sms:
        return 'SMS';
      case MessageChannel.email:
        return 'Email';
      case MessageChannel.chat:
        return 'Chat';
      case MessageChannel.other:
        return 'Other';
    }
  }

  static IconData iconFor(MessageChannel channel) {
    switch (channel) {
      case MessageChannel.sms:
        return Icons.sms_outlined;
      case MessageChannel.email:
        return Icons.email_outlined;
      case MessageChannel.chat:
        return Icons.chat_bubble_outline;
      case MessageChannel.other:
        return Icons.notes_outlined;
    }
  }

  @override
  Widget build(BuildContext context) {
    return Wrap(
      spacing: AppSpacing.sm,
      runSpacing: AppSpacing.sm,
      children: MessageChannel.values.map((channel) {
        final isSelected = channel == selectedChannel;
        return ChoiceChip(
          avatar: Icon(
            iconFor(channel),
            size: 16,
            color: isSelected ? AppColors.primary : AppColors.textSecondary,
          ),
          label: Text(labelFor(channel)),
          selected: isSelected,
          onSelected: enabled ? (_) => onChanged(channel) : null,
          selectedColor: AppColors.accent.withValues(alpha: 0.2),
        );
      }).toList(),
    );
  }
}
