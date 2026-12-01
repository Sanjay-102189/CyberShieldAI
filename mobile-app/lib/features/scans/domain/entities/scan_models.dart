enum ScanType {
  url('URL'),
  message('MESSAGE'),
  file('FILE');

  const ScanType(this.value);
  final String value;

  static ScanType fromJson(String raw) {
    return ScanType.values.firstWhere(
      (e) => e.value == raw,
      orElse: () => throw FormatException('Unknown ScanType: $raw'),
    );
  }
}

enum ThreatVerdict {
  safe('SAFE'),
  malicious('MALICIOUS'),
  suspicious('SUSPICIOUS'),
  inconclusive('INCONCLUSIVE');

  const ThreatVerdict(this.value);
  final String value;

  static ThreatVerdict fromJson(String raw) {
    return ThreatVerdict.values.firstWhere(
      (e) => e.value == raw,
      orElse: () => throw FormatException('Unknown ThreatVerdict: $raw'),
    );
  }
}

enum AssessmentLevel {
  insufficientEvidence('INSUFFICIENT_EVIDENCE'),
  lowCoverage('LOW_COVERAGE'),
  moderateCoverage('MODERATE_COVERAGE'),
  highCoverage('HIGH_COVERAGE');

  const AssessmentLevel(this.value);
  final String value;

  static AssessmentLevel fromJson(String raw) {
    return AssessmentLevel.values.firstWhere(
      (e) => e.value == raw,
      orElse: () => throw FormatException('Unknown AssessmentLevel: $raw'),
    );
  }
}

enum RiskLevel {
  low('LOW'),
  medium('MEDIUM'),
  high('HIGH'),
  unknown('UNKNOWN');

  const RiskLevel(this.value);
  final String value;

  static RiskLevel fromJson(String raw) {
    return RiskLevel.values.firstWhere(
      (e) => e.value == raw,
      orElse: () => throw FormatException('Unknown RiskLevel: $raw'),
    );
  }
}

enum MessageChannel {
  sms('sms'),
  email('email'),
  chat('chat'),
  other('other');

  const MessageChannel(this.value);
  final String value;

  static MessageChannel fromJson(String raw) {
    return MessageChannel.values.firstWhere(
      (e) => e.value == raw,
      orElse: () => MessageChannel.other,
    );
  }
}

class SanitizedScanTarget {
  const SanitizedScanTarget({
    required this.sanitizedUrl,
    required this.hostname,
    required this.originalScheme,
    required this.port,
    required this.isIpLiteral,
    required this.redactedQueryParams,
  });

  final String sanitizedUrl;
  final String hostname;
  final String originalScheme;
  final String port;
  final bool isIpLiteral;
  final List<String> redactedQueryParams;

  factory SanitizedScanTarget.fromJson(Map<String, dynamic> json) {
    return SanitizedScanTarget(
      sanitizedUrl: json['sanitizedUrl'] as String,
      hostname: json['hostname'] as String,
      originalScheme: json['originalScheme'] as String,
      port: (json['port'] as String?) ?? '',
      isIpLiteral: json['isIpLiteral'] as bool,
      redactedQueryParams: List<String>.unmodifiable(
        (json['redactedQueryParams'] as List<dynamic>? ?? const []).map(
          (e) => e as String,
        ),
      ),
    );
  }
}

class MessageSummary {
  const MessageSummary({
    required this.channel,
    required this.characterLength,
    required this.extractedUrlCount,
    required this.scannedUrlCount,
    required this.malformedOrBlockedUrlCount,
    required this.detectedCategories,
  });

  final MessageChannel channel;
  final int characterLength;
  final int extractedUrlCount;
  final int scannedUrlCount;
  final int malformedOrBlockedUrlCount;
  final List<String> detectedCategories;

  factory MessageSummary.fromJson(Map<String, dynamic> json) {
    return MessageSummary(
      channel: MessageChannel.fromJson(json['channel'] as String? ?? 'other'),
      characterLength: json['characterLength'] as int,
      extractedUrlCount: json['extractedUrlCount'] as int,
      scannedUrlCount: json['scannedUrlCount'] as int,
      malformedOrBlockedUrlCount: json['malformedOrBlockedUrlCount'] as int,
      detectedCategories: List<String>.unmodifiable(
        (json['detectedCategories'] as List<dynamic>? ?? const []).map(
          (e) => e as String,
        ),
      ),
    );
  }
}

class FileSummary {
  const FileSummary({
    required this.fileExtension,
    required this.detectedMimeType,
    required this.sizeBytes,
    required this.staticIndicators,
    required this.hashLookupPerformed,
  });

  final String fileExtension;
  final String detectedMimeType;
  final int sizeBytes;
  final List<String> staticIndicators;
  final bool hashLookupPerformed;

  factory FileSummary.fromJson(Map<String, dynamic> json) {
    return FileSummary(
      fileExtension: json['fileExtension'] as String,
      detectedMimeType: json['detectedMimeType'] as String,
      sizeBytes: json['sizeBytes'] as int,
      staticIndicators: List<String>.unmodifiable(
        (json['staticIndicators'] as List<dynamic>? ?? const []).map(
          (e) => e as String,
        ),
      ),
      hashLookupPerformed: (json['hashLookupPerformed'] as bool?) ?? false,
    );
  }
}

class ThreatEvidence {
  const ThreatEvidence({
    required this.source,
    this.origin,
    required this.indicatorType,
    this.indicatorValue,
    required this.severity,
    required this.confidence,
    required this.reliability,
    required this.timestamp,
    required this.explanation,
    this.expiresAt,
  });

  final String source;
  final String? origin;
  final String indicatorType;
  final String? indicatorValue;
  final String severity;
  final String confidence;
  final String reliability;
  final DateTime timestamp;
  final String explanation;
  final DateTime? expiresAt;

  factory ThreatEvidence.fromJson(Map<String, dynamic> json) {
    return ThreatEvidence(
      source: json['source'] as String,
      origin: json['origin'] as String?,
      indicatorType: json['indicatorType'] as String,
      indicatorValue: json['indicatorValue'] as String?,
      severity: json['severity'] as String,
      confidence: json['confidence'] as String,
      reliability: json['reliability'] as String,
      timestamp: DateTime.parse(json['timestamp'] as String),
      explanation: json['explanation'] as String,
      expiresAt: json['expiresAt'] != null
          ? DateTime.parse(json['expiresAt'] as String)
          : null,
    );
  }
}

class ProviderStatusSummary {
  const ProviderStatusSummary({
    required this.providerName,
    required this.available,
    required this.queryStatus,
    required this.errorCategory,
  });

  final String providerName;
  final bool available;
  final String queryStatus;
  final String errorCategory;

  factory ProviderStatusSummary.fromJson(Map<String, dynamic> json) {
    return ProviderStatusSummary(
      providerName: json['providerName'] as String,
      available: json['available'] as bool,
      queryStatus: json['queryStatus'] as String,
      errorCategory: json['errorCategory'] as String,
    );
  }
}

class ScanResult {
  const ScanResult({
    required this.scanId,
    required this.scanType,
    required this.verdict,
    required this.assessmentLevel,
    this.target,
    this.messageSummary,
    this.fileSummary,
    required this.evidenceSummary,
    required this.appliedRules,
    required this.explanation,
    required this.providerStatus,
    required this.createdAt,
    this.persisted,
    this.expiresAt,
    this.persistenceWarning,
    this.evidenceAvailable,
    this.evidenceRetentionExpired,
    this.aiExplanation,
  });

  final String scanId;
  final ScanType scanType;
  final ThreatVerdict verdict;
  final AssessmentLevel assessmentLevel;
  final SanitizedScanTarget? target;
  final MessageSummary? messageSummary;
  final FileSummary? fileSummary;
  final List<ThreatEvidence> evidenceSummary;
  final List<String> appliedRules;
  final String explanation;
  final List<ProviderStatusSummary> providerStatus;
  final DateTime createdAt;
  final bool? persisted;
  final DateTime? expiresAt;
  final String? persistenceWarning;
  final bool? evidenceAvailable;
  final bool? evidenceRetentionExpired;
  final AIExplanationResponse? aiExplanation;

  factory ScanResult.fromJson(Map<String, dynamic> json) {
    return ScanResult(
      scanId: json['scanId'] as String,
      scanType: ScanType.fromJson(json['scanType'] as String),
      verdict: ThreatVerdict.fromJson(json['verdict'] as String),
      assessmentLevel: AssessmentLevel.fromJson(
        json['assessmentLevel'] as String,
      ),
      target: json['target'] != null
          ? SanitizedScanTarget.fromJson(json['target'] as Map<String, dynamic>)
          : null,
      messageSummary: json['messageSummary'] != null
          ? MessageSummary.fromJson(
              json['messageSummary'] as Map<String, dynamic>,
            )
          : null,
      fileSummary: json['fileSummary'] != null
          ? FileSummary.fromJson(json['fileSummary'] as Map<String, dynamic>)
          : null,
      evidenceSummary: List<ThreatEvidence>.unmodifiable(
        (json['evidenceSummary'] as List<dynamic>? ?? const []).map(
          (e) => ThreatEvidence.fromJson(e as Map<String, dynamic>),
        ),
      ),
      appliedRules: List<String>.unmodifiable(
        (json['appliedRules'] as List<dynamic>? ?? const []).map(
          (e) => e as String,
        ),
      ),
      explanation: json['explanation'] as String,
      providerStatus: List<ProviderStatusSummary>.unmodifiable(
        (json['providerStatus'] as List<dynamic>? ?? const []).map(
          (e) => ProviderStatusSummary.fromJson(e as Map<String, dynamic>),
        ),
      ),
      createdAt: DateTime.parse(json['createdAt'] as String),
      persisted: json['persisted'] as bool?,
      expiresAt: json['expiresAt'] != null
          ? DateTime.parse(json['expiresAt'] as String)
          : null,
      persistenceWarning: json['persistenceWarning'] as String?,
      evidenceAvailable: json['evidenceAvailable'] as bool?,
      evidenceRetentionExpired: json['evidenceRetentionExpired'] as bool?,
      aiExplanation: json['aiExplanation'] != null
          ? AIExplanationResponse.fromJson(
              json['aiExplanation'] as Map<String, dynamic>,
            )
          : null,
    );
  }
}

class ScanHistoryItem {
  const ScanHistoryItem({
    required this.scanId,
    required this.scanType,
    required this.verdict,
    required this.assessmentLevel,
    this.target,
    this.messageSummary,
    this.fileSummary,
    required this.evidenceCount,
    required this.createdAt,
    required this.expiresAt,
  });

  final String scanId;
  final ScanType scanType;
  final ThreatVerdict verdict;
  final AssessmentLevel assessmentLevel;
  final SanitizedScanTarget? target;
  final MessageSummary? messageSummary;
  final FileSummary? fileSummary;
  final int evidenceCount;
  final DateTime createdAt;
  final DateTime expiresAt;

  factory ScanHistoryItem.fromJson(Map<String, dynamic> json) {
    return ScanHistoryItem(
      scanId: json['scanId'] as String,
      scanType: ScanType.fromJson(json['scanType'] as String),
      verdict: ThreatVerdict.fromJson(json['verdict'] as String),
      assessmentLevel: AssessmentLevel.fromJson(
        json['assessmentLevel'] as String,
      ),
      target: json['target'] != null
          ? SanitizedScanTarget.fromJson(json['target'] as Map<String, dynamic>)
          : null,
      messageSummary: json['messageSummary'] != null
          ? MessageSummary.fromJson(
              json['messageSummary'] as Map<String, dynamic>,
            )
          : null,
      fileSummary: json['fileSummary'] != null
          ? FileSummary.fromJson(json['fileSummary'] as Map<String, dynamic>)
          : null,
      evidenceCount: json['evidenceCount'] as int,
      createdAt: DateTime.parse(json['createdAt'] as String),
      expiresAt: DateTime.parse(json['expiresAt'] as String),
    );
  }
}

class ScanPagination {
  const ScanPagination({
    required this.page,
    required this.limit,
    required this.totalItems,
    required this.totalPages,
    required this.hasNextPage,
    required this.hasPreviousPage,
  });

  final int page;
  final int limit;
  final int totalItems;
  final int totalPages;
  final bool hasNextPage;
  final bool hasPreviousPage;

  factory ScanPagination.fromJson(Map<String, dynamic> json) {
    return ScanPagination(
      page: json['page'] as int,
      limit: json['limit'] as int,
      totalItems: json['totalItems'] as int,
      totalPages: json['totalPages'] as int,
      hasNextPage: json['hasNextPage'] as bool,
      hasPreviousPage: json['hasPreviousPage'] as bool,
    );
  }
}

class PaginatedScansResult {
  const PaginatedScansResult({required this.items, required this.pagination});

  final List<ScanHistoryItem> items;
  final ScanPagination pagination;

  factory PaginatedScansResult.fromJson(Map<String, dynamic> json) {
    return PaginatedScansResult(
      items: List<ScanHistoryItem>.unmodifiable(
        (json['items'] as List<dynamic>? ?? const []).map(
          (e) => ScanHistoryItem.fromJson(e as Map<String, dynamic>),
        ),
      ),
      pagination: ScanPagination.fromJson(
        json['pagination'] as Map<String, dynamic>,
      ),
    );
  }
}

class AIExplanationStructured {
  const AIExplanationStructured({
    required this.summary,
    required this.keyFindings,
    required this.recommendedActions,
    required this.limitations,
  });

  final String summary;
  final List<String> keyFindings;
  final List<String> recommendedActions;
  final String limitations;

  factory AIExplanationStructured.fromJson(Map<String, dynamic> json) {
    return AIExplanationStructured(
      summary: json['summary'] as String,
      keyFindings: List<String>.unmodifiable(
        (json['keyFindings'] as List<dynamic>? ?? const []).map(
          (e) => e as String,
        ),
      ),
      recommendedActions: List<String>.unmodifiable(
        (json['recommendedActions'] as List<dynamic>? ?? const []).map(
          (e) => e as String,
        ),
      ),
      limitations: json['limitations'] as String,
    );
  }
}

class AIExplanationResponse {
  const AIExplanationResponse({
    required this.scanId,
    required this.verdict,
    required this.riskLevel,
    required this.generatedBy,
    required this.providerName,
    required this.generatedAt,
    required this.explanation,
  });

  final String scanId;
  final ThreatVerdict verdict;
  final RiskLevel riskLevel;
  final String generatedBy;
  final String providerName;
  final DateTime generatedAt;
  final AIExplanationStructured explanation;

  factory AIExplanationResponse.fromJson(Map<String, dynamic> json) {
    return AIExplanationResponse(
      scanId: json['scanId'] as String,
      verdict: ThreatVerdict.fromJson(json['verdict'] as String),
      riskLevel: RiskLevel.fromJson(json['riskLevel'] as String),
      generatedBy: json['generatedBy'] as String,
      providerName: json['providerName'] as String,
      generatedAt: DateTime.parse(json['generatedAt'] as String),
      explanation: AIExplanationStructured.fromJson(
        json['explanation'] as Map<String, dynamic>,
      ),
    );
  }
}
