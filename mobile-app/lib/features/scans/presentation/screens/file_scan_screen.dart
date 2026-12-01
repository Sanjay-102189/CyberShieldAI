import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import '../../../../core/constants/app_colors.dart';
import '../../../../core/constants/app_spacing.dart';
import '../../../../core/router/route_names.dart';
import '../../domain/entities/scan_models.dart';
import '../providers/file_scan_controller.dart';
import 'scan_detail_screen.dart';

typedef PickFileFn = Future<SelectedFileItem?> Function();

Future<SelectedFileItem?> defaultPickFile() async {
  final result = await FilePicker.pickFiles(
    type: FileType.custom,
    allowedExtensions: supportedFileScanExtensions.toList(growable: false),
    withData: false,
    withReadStream: false,
  );
  if (result == null || result.files.isEmpty) {
    return null;
  }
  final picked = result.files.first;
  final ext = FileScanController.extractExtension(picked.name) ?? '';
  return SelectedFileItem(
    fileName: picked.name,
    filePath: picked.path,
    bytes: picked.bytes,
    sizeBytes: picked.size,
    extension: ext,
  );
}

class FileScanScreen extends ConsumerStatefulWidget {
  const FileScanScreen({super.key, this.pickFileFn});

  final PickFileFn? pickFileFn;

  @override
  ConsumerState<FileScanScreen> createState() => _FileScanScreenState();
}

class _FileScanScreenState extends ConsumerState<FileScanScreen> {
  Future<void> _handlePickFile() async {
    final picker = widget.pickFileFn ?? defaultPickFile;
    try {
      final picked = await picker();
      if (!mounted || picked == null) return;
      ref
          .read(fileScanControllerProvider.notifier)
          .selectFile(
            fileName: picked.fileName,
            filePath: picked.filePath,
            bytes: picked.bytes,
            sizeBytes: picked.sizeBytes,
          );
    } catch (_) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('Unable to open file picker.')),
      );
    }
  }

  Future<void> _handleScan() async {
    final result = await ref
        .read(fileScanControllerProvider.notifier)
        .submitScan();
    if (!mounted || result == null) return;

    if (result.persisted != false) {
      final router = GoRouter.maybeOf(context);
      if (router != null) {
        router.push(AppRoutes.scanDetailPath(result.scanId));
      } else {
        await Navigator.of(context).push(
          MaterialPageRoute<void>(
            builder: (_) => ScanDetailScreen(scanId: result.scanId),
          ),
        );
      }
    }
  }

  String _formatBytes(int bytes) {
    if (bytes < 1024) return '$bytes B';
    if (bytes < 1024 * 1024) {
      return '${(bytes / 1024).toStringAsFixed(1)} KB';
    }
    return '${(bytes / (1024 * 1024)).toStringAsFixed(2)} MB';
  }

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

  @override
  Widget build(BuildContext context) {
    final state = ref.watch(fileScanControllerProvider);
    final controller = ref.read(fileScanControllerProvider.notifier);
    final theme = Theme.of(context);
    final selected = state.selectedFile;

    return Scaffold(
      appBar: AppBar(title: const Text('Scan File & Document')),
      body: SafeArea(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(AppSpacing.md),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Card(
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
                      Text(
                        'Supported formats: PDF, TXT, CSV, DOCX, XLSX, PPTX, PNG, JPG (max 10 MB)',
                        style: theme.textTheme.bodySmall?.copyWith(
                          color: AppColors.textSecondary,
                        ),
                      ),
                      const SizedBox(height: AppSpacing.md),
                      OutlinedButton.icon(
                        key: const Key('pick_file_button'),
                        onPressed: state.isLoading ? null : _handlePickFile,
                        icon: const Icon(Icons.upload_file_outlined),
                        label: Text(
                          selected == null ? 'Choose File' : 'Change File',
                        ),
                      ),
                      if (selected != null) ...[
                        const SizedBox(height: AppSpacing.md),
                        Container(
                          key: const Key('selected_file_summary'),
                          padding: const EdgeInsets.all(AppSpacing.sm),
                          decoration: BoxDecoration(
                            borderRadius: BorderRadius.circular(
                              AppSpacing.radiusSm,
                            ),
                            border: Border.all(color: AppColors.borderLight),
                          ),
                          child: Row(
                            children: [
                              const Icon(Icons.insert_drive_file_outlined),
                              const SizedBox(width: AppSpacing.sm),
                              Expanded(
                                child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: [
                                    Text(
                                      selected.fileName,
                                      style: theme.textTheme.bodyMedium
                                          ?.copyWith(
                                            fontWeight: FontWeight.w600,
                                          ),
                                      overflow: TextOverflow.ellipsis,
                                    ),
                                    Text(
                                      '${selected.extension.toUpperCase()} • ${_formatBytes(selected.sizeBytes)}',
                                      style: theme.textTheme.bodySmall
                                          ?.copyWith(
                                            color: AppColors.textSecondary,
                                          ),
                                    ),
                                  ],
                                ),
                              ),
                              IconButton(
                                key: const Key('clear_file_button'),
                                tooltip: 'Clear selection',
                                onPressed: state.isLoading
                                    ? null
                                    : controller.clearSelection,
                                icon: const Icon(Icons.close),
                              ),
                            ],
                          ),
                        ),
                      ],
                    ],
                  ),
                ),
              ),
              const SizedBox(height: AppSpacing.md),
              Card(
                elevation: 0,
                shape: RoundedRectangleBorder(
                  borderRadius: BorderRadius.circular(AppSpacing.radiusMd),
                  side: const BorderSide(color: AppColors.borderLight),
                ),
                child: Padding(
                  padding: const EdgeInsets.all(AppSpacing.sm),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      CheckboxListTile(
                        key: const Key('allow_hash_lookup_checkbox'),
                        contentPadding: EdgeInsets.zero,
                        value: state.allowHashLookup,
                        onChanged: state.isLoading
                            ? null
                            : (val) =>
                                  controller.setAllowHashLookup(val ?? false),
                        title: const Text(
                          'Check SHA-256 reputation with VirusTotal',
                        ),
                        subtitle: const Text(
                          'Optional (off by default). Your file is never uploaded to VirusTotal, '
                          'but opting in shares its SHA-256 hash externally, which can disclose that a known or private file was scanned.',
                        ),
                      ),
                    ],
                  ),
                ),
              ),
              if (state.validationError != null) ...[
                const SizedBox(height: AppSpacing.sm),
                Text(
                  state.validationError!,
                  key: const Key('file_validation_error'),
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: AppColors.threatCritical,
                  ),
                ),
              ],
              if (state.failure != null) ...[
                const SizedBox(height: AppSpacing.sm),
                Text(
                  state.failure!.message,
                  key: const Key('file_scan_failure'),
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: AppColors.threatCritical,
                  ),
                ),
              ],
              if (state.isCancelled) ...[
                const SizedBox(height: AppSpacing.sm),
                Text(
                  'File scan cancelled.',
                  key: const Key('file_scan_cancelled'),
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: AppColors.textSecondary,
                  ),
                ),
              ],
              const SizedBox(height: AppSpacing.md),
              if (state.isLoading) ...[
                LinearProgressIndicator(value: state.uploadProgress),
                const SizedBox(height: AppSpacing.sm),
                OutlinedButton.icon(
                  key: const Key('cancel_file_scan_button'),
                  onPressed: controller.cancel,
                  icon: const Icon(Icons.close),
                  label: const Text('Cancel Scan'),
                ),
              ] else
                ElevatedButton.icon(
                  key: const Key('submit_file_scan_button'),
                  onPressed: _handleScan,
                  icon: const Icon(Icons.shield_outlined),
                  label: const Text('Scan File'),
                ),
              if (state.result != null && state.result!.persisted == false) ...[
                const SizedBox(height: AppSpacing.md),
                Card(
                  elevation: 0,
                  shape: RoundedRectangleBorder(
                    borderRadius: BorderRadius.circular(AppSpacing.radiusMd),
                    side: BorderSide(
                      color: _verdictColor(state.result!.verdict),
                    ),
                  ),
                  child: Padding(
                    padding: const EdgeInsets.all(AppSpacing.md),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          'Verdict: ${state.result!.verdict.value}',
                          style: theme.textTheme.titleMedium?.copyWith(
                            color: _verdictColor(state.result!.verdict),
                            fontWeight: FontWeight.w700,
                          ),
                        ),
                        const SizedBox(height: AppSpacing.xs),
                        Text(state.result!.explanation),
                        if (state.persistenceWarning != null) ...[
                          const SizedBox(height: AppSpacing.sm),
                          Text(
                            state.persistenceWarning!,
                            style: theme.textTheme.bodySmall?.copyWith(
                              color: AppColors.threatMedium,
                            ),
                          ),
                        ],
                      ],
                    ),
                  ),
                ),
              ],
            ],
          ),
        ),
      ),
    );
  }
}
