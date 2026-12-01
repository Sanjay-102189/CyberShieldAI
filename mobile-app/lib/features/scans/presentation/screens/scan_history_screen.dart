import 'package:dio/dio.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import '../../../../core/constants/app_colors.dart';
import '../../../../core/constants/app_spacing.dart';
import '../../../../core/router/route_names.dart';
import '../../data/repositories/scan_repository_impl.dart';
import '../../domain/entities/scan_failure.dart';
import '../../domain/entities/scan_models.dart';
import 'scan_detail_screen.dart';

class ScanHistoryScreen extends ConsumerStatefulWidget {
  const ScanHistoryScreen({super.key});

  @override
  ConsumerState<ScanHistoryScreen> createState() => _ScanHistoryScreenState();
}

class _ScanHistoryScreenState extends ConsumerState<ScanHistoryScreen> {
  CancelToken? _cancelToken;
  int _page = 1;
  bool _isLoading = true;
  bool _isNavigating = false;
  PaginatedScansResult? _history;
  ScanFailure? _failure;

  @override
  void initState() {
    super.initState();
    _loadPage(1);
  }

  @override
  void dispose() {
    _cancelToken?.cancel('Disposed');
    super.dispose();
  }

  Future<void> _loadPage(int page) async {
    _cancelToken?.cancel('Page changed');
    final token = CancelToken();
    _cancelToken = token;

    setState(() {
      _isLoading = true;
      _failure = null;
    });

    try {
      final res = await ref
          .read(scanRepositoryProvider)
          .listScans(page: page, cancelToken: token);
      if (!mounted || token.isCancelled) return;
      setState(() {
        _page = page;
        _isLoading = false;
        _history = res;
      });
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
          message: 'Unable to load scan history.',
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

  String _subtitleForItem(ScanHistoryItem item) {
    if (item.scanType == ScanType.message && item.messageSummary != null) {
      final summary = item.messageSummary!;
      return 'Channel: ${summary.channel.value} • '
          '${summary.characterLength} chars • '
          '${summary.scannedUrlCount} URL(s)';
    }
    if (item.scanType == ScanType.file && item.fileSummary != null) {
      final summary = item.fileSummary!;
      return 'Format: ${summary.fileExtension.toUpperCase()} • '
          '${summary.sizeBytes} B';
    }
    if (item.target != null) {
      return item.target!.hostname;
    }
    return item.assessmentLevel.value;
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Scan History')),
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
                        onPressed: () => _loadPage(_page),
                        child: const Text('Retry'),
                      ),
                    ],
                  ),
                ),
              )
            : _history == null || _history!.items.isEmpty
            ? const Center(child: Text('No scans recorded yet.'))
            : Column(
                children: [
                  Expanded(
                    child: ListView.separated(
                      padding: const EdgeInsets.all(AppSpacing.md),
                      itemCount: _history!.items.length,
                      separatorBuilder: (_, _) =>
                          const SizedBox(height: AppSpacing.sm),
                      itemBuilder: (context, index) {
                        final item = _history!.items[index];
                        final color = _verdictColor(item.verdict);
                        return Card(
                          elevation: 0,
                          shape: RoundedRectangleBorder(
                            borderRadius: BorderRadius.circular(
                              AppSpacing.radiusMd,
                            ),
                            side: const BorderSide(
                              color: AppColors.borderLight,
                            ),
                          ),
                          child: ListTile(
                            leading: Icon(
                              item.scanType == ScanType.message
                                  ? Icons.sms_outlined
                                  : item.scanType == ScanType.file
                                  ? Icons.insert_drive_file_outlined
                                  : Icons.link,
                              color: color,
                            ),
                            title: Text(
                              '${item.scanType.value} • ${item.verdict.value}',
                              style: TextStyle(
                                color: color,
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                            subtitle: Text(_subtitleForItem(item)),
                            trailing: const Icon(Icons.chevron_right),
                            onTap: () async {
                              if (_isNavigating) return;
                              if (!AppRoutes.isValidScanId(item.scanId)) {
                                ScaffoldMessenger.of(context).showSnackBar(
                                  const SnackBar(
                                    content: Text('Invalid scan ID.'),
                                  ),
                                );
                                return;
                              }
                              _isNavigating = true;
                              try {
                                final router = GoRouter.maybeOf(context);
                                if (router != null) {
                                  await router.push(
                                    AppRoutes.scanDetailPath(item.scanId),
                                  );
                                } else {
                                  await Navigator.of(context).push(
                                    MaterialPageRoute<void>(
                                      builder: (_) =>
                                          ScanDetailScreen(scanId: item.scanId),
                                    ),
                                  );
                                }
                              } finally {
                                if (mounted) {
                                  _isNavigating = false;
                                }
                              }
                            },
                          ),
                        );
                      },
                    ),
                  ),
                  Padding(
                    padding: const EdgeInsets.all(AppSpacing.md),
                    child: Row(
                      mainAxisAlignment: MainAxisAlignment.spaceBetween,
                      children: [
                        OutlinedButton(
                          key: const Key('history_prev_button'),
                          onPressed: _history!.pagination.hasPreviousPage
                              ? () => _loadPage(_page - 1)
                              : null,
                          child: const Text('Previous'),
                        ),
                        Text(
                          'Page ${_history!.pagination.page} of ${_history!.pagination.totalPages}',
                        ),
                        OutlinedButton(
                          key: const Key('history_next_button'),
                          onPressed: _history!.pagination.hasNextPage
                              ? () => _loadPage(_page + 1)
                              : null,
                          child: const Text('Next'),
                        ),
                      ],
                    ),
                  ),
                ],
              ),
      ),
    );
  }
}
