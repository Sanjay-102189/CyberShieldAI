import 'package:dio/dio.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import '../../../../core/constants/app_colors.dart';
import '../../../../core/constants/app_spacing.dart';
import '../../data/repositories/scan_repository_impl.dart';
import '../../domain/entities/scan_failure.dart';
import '../../domain/entities/scan_models.dart';
import '../providers/ai_explanation_controller.dart';
import '../widgets/ai_explanation_card.dart';

class ScanDetailScreen extends ConsumerStatefulWidget {
  const ScanDetailScreen({super.key, required this.scanId});

  final String scanId;

  @override
  ConsumerState<ScanDetailScreen> createState() => _ScanDetailScreenState();
}

class _ScanDetailScreenState extends ConsumerState<ScanDetailScreen> {
  CancelToken? _cancelToken;
  bool _isLoading = true;
  ScanResult? _detail;
  ScanFailure? _failure;

  @override
  void initState() {
    super.initState();
    _loadDetails();
  }

  @override
  void dispose() {
    _cancelToken?.cancel('Disposed');
    super.dispose();
  }

  Future<void> _loadDetails() async {
    _cancelToken?.cancel('Reloading');
    final token = CancelToken();
    _cancelToken = token;

    setState(() {
      _isLoading = true;
      _failure = null;
    });

    try {
      final result = await ref
          .read(scanRepositoryProvider)
          .getScanDetails(widget.scanId, cancelToken: token);
      if (!mounted || token.isCancelled) return;
      setState(() {
        _isLoading = false;
        _detail = result;
      });
      ref
          .read(aiExplanationControllerProvider(widget.scanId).notifier)
          .hydrateFromPersisted(result.aiExplanation);
    } on ScanFailure catch (err) {
      if (!mounted || err.isCancelled || token.isCancelled) return;
      setState(() {
        _isLoading = false;
        _failure = err;
      });
    } catch (_) {
      if (!mounted || token.isCancelled) return;
      setState(() {
        _isLoading = false;
        _failure = const ScanFailure(
          code: 'UNEXPECTED_ERROR',
          message: 'Unable to load scan details.',
        );
      });
    }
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
    final theme = Theme.of(context);
    final aiState = ref.watch(aiExplanationControllerProvider(widget.scanId));

    return Scaffold(
      appBar: AppBar(title: const Text('Scan Details')),
      body: SafeArea(
        child: _isLoading
            ? const Center(child: CircularProgressIndicator())
            : _failure != null
            ? Center(
                child: Padding(
                  padding: const EdgeInsets.all(AppSpacing.lg),
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      const Icon(
                        Icons.error_outline,
                        size: 48,
                        color: AppColors.threatCritical,
                      ),
                      const SizedBox(height: AppSpacing.md),
                      Text(_failure!.message, textAlign: TextAlign.center),
                      const SizedBox(height: AppSpacing.md),
                      ElevatedButton(
                        onPressed: _loadDetails,
                        child: const Text('Retry'),
                      ),
                    ],
                  ),
                ),
              )
            : _detail == null
            ? const SizedBox.shrink()
            : SingleChildScrollView(
                padding: const EdgeInsets.all(AppSpacing.md),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Card(
                      elevation: 0,
                      shape: RoundedRectangleBorder(
                        borderRadius: BorderRadius.circular(
                          AppSpacing.radiusMd,
                        ),
                        side: BorderSide(
                          color: _verdictColor(
                            _detail!.verdict,
                          ).withValues(alpha: 0.5),
                        ),
                      ),
                      child: Padding(
                        padding: const EdgeInsets.all(AppSpacing.md),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Wrap(
                              spacing: AppSpacing.sm,
                              runSpacing: AppSpacing.xs,
                              children: [
                                Chip(label: Text(_detail!.scanType.value)),
                                Chip(
                                  label: Text(_detail!.verdict.value),
                                  backgroundColor: _verdictColor(
                                    _detail!.verdict,
                                  ).withValues(alpha: 0.15),
                                ),
                                Chip(
                                  label: Text(
                                    'Coverage: ${_detail!.assessmentLevel.value}',
                                  ),
                                ),
                                if (aiState.response != null)
                                  Chip(
                                    label: Text(
                                      'Risk: ${aiState.response!.riskLevel.value}',
                                    ),
                                  ),
                              ],
                            ),
                            const SizedBox(height: AppSpacing.sm),
                            Text(
                              _detail!.explanation,
                              style: theme.textTheme.bodyMedium,
                            ),
                            if (_detail!.target != null) ...[
                              const SizedBox(height: AppSpacing.sm),
                              Text(
                                'Host: ${_detail!.target!.hostname}',
                                style: theme.textTheme.bodySmall,
                              ),
                              Text(
                                'Sanitized URL: ${_detail!.target!.sanitizedUrl}',
                                style: theme.textTheme.bodySmall?.copyWith(
                                  color: AppColors.textSecondary,
                                ),
                              ),
                            ],
                            if (_detail!.messageSummary != null) ...[
                              const SizedBox(height: AppSpacing.sm),
                              Text(
                                'Channel: ${_detail!.messageSummary!.channel.value} • '
                                'Length: ${_detail!.messageSummary!.characterLength} chars • '
                                'URLs Scanned: ${_detail!.messageSummary!.scannedUrlCount}/${_detail!.messageSummary!.extractedUrlCount}',
                                style: theme.textTheme.bodySmall?.copyWith(
                                  color: AppColors.textSecondary,
                                ),
                              ),
                            ],
                            if (_detail!.fileSummary != null) ...[
                              const SizedBox(height: AppSpacing.sm),
                              Text(
                                'Format: ${_detail!.fileSummary!.fileExtension.toUpperCase()} '
                                '(${_detail!.fileSummary!.detectedMimeType}) • '
                                'Size: ${_detail!.fileSummary!.sizeBytes} B',
                                style: theme.textTheme.bodySmall?.copyWith(
                                  color: AppColors.textSecondary,
                                ),
                              ),
                              Text(
                                'External hash lookup: ${_detail!.fileSummary!.hashLookupPerformed ? 'Performed' : 'Not performed'}',
                                style: theme.textTheme.bodySmall?.copyWith(
                                  color: AppColors.textSecondary,
                                ),
                              ),
                              if (_detail!
                                  .fileSummary!
                                  .staticIndicators
                                  .isNotEmpty)
                                Text(
                                  'Indicators: ${_detail!.fileSummary!.staticIndicators.join(', ')}',
                                  style: theme.textTheme.bodySmall?.copyWith(
                                    color: AppColors.textSecondary,
                                  ),
                                ),
                            ],
                          ],
                        ),
                      ),
                    ),
                    const SizedBox(height: AppSpacing.md),
                    AIExplanationCard(scanId: widget.scanId),
                    const SizedBox(height: AppSpacing.md),
                    Card(
                      elevation: 0,
                      shape: RoundedRectangleBorder(
                        borderRadius: BorderRadius.circular(
                          AppSpacing.radiusMd,
                        ),
                        side: const BorderSide(color: AppColors.borderLight),
                      ),
                      child: Padding(
                        padding: const EdgeInsets.all(AppSpacing.md),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(
                              'Evidence & Retention',
                              style: theme.textTheme.titleSmall?.copyWith(
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                            const SizedBox(height: AppSpacing.sm),
                            if (_detail!.evidenceRetentionExpired == true)
                              const Text(
                                'Detailed evidence has expired (30-day retention window). Only the retained scan summary is available.',
                              )
                            else if (_detail!.evidenceSummary.isEmpty)
                              const Text('No detailed evidence recorded.')
                            else
                              for (final ev in _detail!.evidenceSummary)
                                Padding(
                                  padding: const EdgeInsets.only(
                                    bottom: AppSpacing.sm,
                                  ),
                                  child: Column(
                                    crossAxisAlignment:
                                        CrossAxisAlignment.start,
                                    children: [
                                      Text(
                                        '${ev.source} • ${ev.severity} (${ev.indicatorType})',
                                        style: theme.textTheme.bodySmall
                                            ?.copyWith(
                                              fontWeight: FontWeight.w600,
                                            ),
                                      ),
                                      Text(ev.explanation),
                                    ],
                                  ),
                                ),
                          ],
                        ),
                      ),
                    ),
                    if (_detail!.providerStatus.isNotEmpty) ...[
                      const SizedBox(height: AppSpacing.md),
                      Card(
                        elevation: 0,
                        shape: RoundedRectangleBorder(
                          borderRadius: BorderRadius.circular(
                            AppSpacing.radiusMd,
                          ),
                          side: const BorderSide(color: AppColors.borderLight),
                        ),
                        child: Padding(
                          padding: const EdgeInsets.all(AppSpacing.md),
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text(
                                'Provider Status',
                                style: theme.textTheme.titleSmall?.copyWith(
                                  fontWeight: FontWeight.w600,
                                ),
                              ),
                              const SizedBox(height: AppSpacing.sm),
                              for (final status in _detail!.providerStatus)
                                Text(
                                  '${status.providerName}: ${status.queryStatus}'
                                  '${status.errorCategory != 'NONE' ? ' (${status.errorCategory})' : ''}',
                                ),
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
