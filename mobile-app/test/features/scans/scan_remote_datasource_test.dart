import 'dart:convert';
import 'dart:typed_data';
import 'package:cybershield_ai/features/scans/data/datasources/scan_remote_datasource.dart';
import 'package:cybershield_ai/features/scans/domain/entities/scan_failure.dart';
import 'package:cybershield_ai/features/scans/domain/entities/scan_models.dart';
import 'package:dio/dio.dart';
import 'package:flutter_test/flutter_test.dart';

class _FakeHttpClientAdapter implements HttpClientAdapter {
  _FakeHttpClientAdapter(this.onFetch);

  final Future<ResponseBody> Function(RequestOptions options) onFetch;

  @override
  Future<ResponseBody> fetch(
    RequestOptions options,
    Stream<Uint8List>? requestStream,
    Future<void>? cancelFuture,
  ) => onFetch(options);

  @override
  void close({bool force = false}) {}
}

ResponseBody _jsonBody(Map<String, dynamic> data, int statusCode) {
  return ResponseBody.fromString(
    jsonEncode(data),
    statusCode,
    headers: {
      Headers.contentTypeHeader: [Headers.jsonContentType],
    },
  );
}

void main() {
  group('ScanRemoteDataSource', () {
    test(
      'sends POST /api/v1/scans/message and parses 201 and 200 persistenceWarning',
      () async {
        RequestOptions? capturedOptions;
        final dio = Dio(BaseOptions(baseUrl: 'https://api.example.com'))
          ..httpClientAdapter = _FakeHttpClientAdapter((options) async {
            capturedOptions = options;
            return _jsonBody({
              'success': true,
              'data': {
                'scanId': '11111111-2222-4333-8444-555555555555',
                'scanType': 'MESSAGE',
                'verdict': 'INCONCLUSIVE',
                'assessmentLevel': 'INSUFFICIENT_EVIDENCE',
                'messageSummary': {
                  'channel': 'sms',
                  'characterLength': 12,
                  'extractedUrlCount': 0,
                  'scannedUrlCount': 0,
                  'malformedOrBlockedUrlCount': 0,
                  'detectedCategories': const [],
                },
                'evidenceSummary': const [],
                'appliedRules': ['MESSAGE_NO_URLS_OR_INDICATORS'],
                'explanation': 'No indicators detected.',
                'providerStatus': const [],
                'createdAt': '2026-11-30T15:00:00.000Z',
                'persisted': true,
                'expiresAt': '2027-02-28T15:00:00.000Z',
              },
            }, 201);
          });

        final dataSource = ScanRemoteDataSource(dio);
        final res = await dataSource.scanMessage(
          message: 'Hello world!',
          channel: MessageChannel.sms,
        );

        expect(capturedOptions?.path, '/api/v1/scans/message');
        expect(capturedOptions?.method, 'POST');
        expect(capturedOptions?.data, {
          'message': 'Hello world!',
          'channel': 'sms',
        });
        expect(res.persisted, isTrue);
        expect(res.verdict, ThreatVerdict.inconclusive);

        // 200 with persistenceWarning
        dio.httpClientAdapter = _FakeHttpClientAdapter(
          (_) async => _jsonBody({
            'success': true,
            'data': {
              'scanId': '22222222-2222-4333-8444-555555555555',
              'scanType': 'MESSAGE',
              'verdict': 'INCONCLUSIVE',
              'assessmentLevel': 'INSUFFICIENT_EVIDENCE',
              'messageSummary': {
                'channel': 'other',
                'characterLength': 12,
                'extractedUrlCount': 0,
                'scannedUrlCount': 0,
                'malformedOrBlockedUrlCount': 0,
                'detectedCategories': const [],
              },
              'evidenceSummary': const [],
              'appliedRules': const [],
              'explanation': 'No indicators.',
              'providerStatus': const [],
              'createdAt': '2026-11-30T15:00:00.000Z',
              'persisted': false,
              'persistenceWarning': 'History unavailable.',
            },
          }, 200),
        );

        final warnRes = await dataSource.scanMessage(message: 'Hello world!');
        expect(warnRes.persisted, isFalse);
        expect(warnRes.persistenceWarning, 'History unavailable.');
      },
    );

    test(
      'calls GET /scans, GET /scans/:scanId, and POST /scans/:scanId/explain',
      () async {
        final paths = <String>[];
        final dio = Dio(BaseOptions(baseUrl: 'https://api.example.com'))
          ..httpClientAdapter = _FakeHttpClientAdapter((options) async {
            paths.add('${options.method} ${options.path}');
            if (options.path == '/api/v1/scans') {
              return _jsonBody({
                'success': true,
                'data': {
                  'items': const [],
                  'pagination': {
                    'page': 1,
                    'limit': 20,
                    'totalItems': 0,
                    'totalPages': 1,
                    'hasNextPage': false,
                    'hasPreviousPage': false,
                  },
                },
              }, 200);
            }
            if (options.path.endsWith('/explain')) {
              return _jsonBody({
                'success': true,
                'data': {
                  'scanId': '11111111-2222-4333-8444-555555555555',
                  'verdict': 'MALICIOUS',
                  'riskLevel': 'HIGH',
                  'generatedBy': 'fallback',
                  'providerName': 'deterministic-template',
                  'generatedAt': '2026-11-30T15:00:00.000Z',
                  'explanation': {
                    'summary': 'Malicious.',
                    'keyFindings': ['Phishing.'],
                    'recommendedActions': ['Avoid.'],
                    'limitations': 'Template.',
                  },
                },
              }, 200);
            }
            return _jsonBody({
              'success': true,
              'data': {
                'scanId': '11111111-2222-4333-8444-555555555555',
                'scanType': 'MESSAGE',
                'verdict': 'MALICIOUS',
                'assessmentLevel': 'LOW_COVERAGE',
                'messageSummary': {
                  'channel': 'email',
                  'characterLength': 50,
                  'extractedUrlCount': 0,
                  'scannedUrlCount': 0,
                  'malformedOrBlockedUrlCount': 0,
                  'detectedCategories': ['URGENCY'],
                },
                'evidenceSummary': const [],
                'appliedRules': const [],
                'explanation': 'Malicious.',
                'providerStatus': const [],
                'createdAt': '2026-11-30T15:00:00.000Z',
                'evidenceAvailable': true,
                'evidenceRetentionExpired': false,
              },
            }, 200);
          });

        final dataSource = ScanRemoteDataSource(dio);
        final list = await dataSource.listScans(scanType: ScanType.message);
        final detail = await dataSource.getScanDetails(
          '11111111-2222-4333-8444-555555555555',
        );
        final explain = await dataSource.explainScan(
          '11111111-2222-4333-8444-555555555555',
        );

        expect(paths, [
          'GET /api/v1/scans',
          'GET /api/v1/scans/11111111-2222-4333-8444-555555555555',
          'POST /api/v1/scans/11111111-2222-4333-8444-555555555555/explain',
        ]);
        expect(list.items, isEmpty);
        expect(detail.evidenceAvailable, isTrue);
        expect(explain.riskLevel, RiskLevel.high);
      },
    );

    test(
      'maps backend error codes and Dio CancelToken to typed ScanFailure',
      () async {
        final dio = Dio(BaseOptions(baseUrl: 'https://api.example.com'))
          ..httpClientAdapter = _FakeHttpClientAdapter(
            (_) async => _jsonBody({
              'success': false,
              'error': {'code': 'RATE_001', 'message': 'Too many requests'},
            }, 429),
          );

        final dataSource = ScanRemoteDataSource(dio);
        await expectLater(
          () => dataSource.scanMessage(message: 'Hello'),
          throwsA(
            isA<ScanFailure>()
                .having((f) => f.code, 'code', 'RATE_001')
                .having((f) => f.statusCode, 'statusCode', 429),
          ),
        );

        final cancelToken = CancelToken()..cancel('User cancelled');
        await expectLater(
          () => dataSource.scanMessage(
            message: 'Hello',
            cancelToken: cancelToken,
          ),
          throwsA(
            isA<ScanFailure>()
                .having((f) => f.code, 'code', 'CANCELLED')
                .having((f) => f.isCancelled, 'isCancelled', true),
          ),
        );
      },
    );

    test(
      'scanFile sends multipart FormData with allowHashLookup field and parses FILE ScanResult',
      () async {
        RequestOptions? capturedOptions;
        final dio = Dio(BaseOptions(baseUrl: 'https://api.example.com'))
          ..httpClientAdapter = _FakeHttpClientAdapter((options) async {
            capturedOptions = options;
            return _jsonBody({
              'success': true,
              'data': {
                'scanId': '33333333-4444-4555-8666-777777777777',
                'scanType': 'FILE',
                'verdict': 'INCONCLUSIVE',
                'assessmentLevel': 'INSUFFICIENT_EVIDENCE',
                'fileSummary': {
                  'fileExtension': 'pdf',
                  'detectedMimeType': 'application/pdf',
                  'sizeBytes': 12,
                  'staticIndicators': <String>[],
                  'hashLookupPerformed': false,
                },
                'evidenceSummary': const [],
                'appliedRules': ['NO_PROVIDER_EVIDENCE'],
                'explanation': 'No reputation provider queried.',
                'providerStatus': const [],
                'createdAt': '2026-12-01T10:00:00.000Z',
                'persisted': true,
              },
            }, 201);
          });

        final dataSource = ScanRemoteDataSource(dio);
        final res = await dataSource.scanFile(
          fileName: 'report.pdf',
          bytes: [0x25, 0x50, 0x44, 0x46, 0x2d, 0x31, 0x2e, 0x37],
          sizeBytes: 8,
          allowHashLookup: false,
        );

        expect(capturedOptions?.path, '/api/v1/scans/file');
        expect(capturedOptions?.method, 'POST');
        expect(capturedOptions?.data, isA<FormData>());
        final form = capturedOptions!.data as FormData;
        expect(form.files.single.key, 'file');
        expect(form.files.single.value.filename, 'report.pdf');
        expect(
          form.fields.any(
            (e) => e.key == 'allowHashLookup' && e.value == 'false',
          ),
          isTrue,
        );
        expect(res.scanType, ScanType.file);
        expect(res.fileSummary?.hashLookupPerformed, isFalse);

        await dataSource.scanFile(
          fileName: 'report.pdf',
          bytes: [0x25, 0x50, 0x44, 0x46, 0x2d],
          sizeBytes: 5,
          allowHashLookup: true,
        );
        final formOptIn = capturedOptions!.data as FormData;
        expect(
          formOptIn.fields.any(
            (e) => e.key == 'allowHashLookup' && e.value == 'true',
          ),
          isTrue,
        );
      },
    );
  });
}
