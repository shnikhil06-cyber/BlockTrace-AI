export type RiskTier = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "NORMAL";
export type ReviewStatus = "unreviewed" | "investigating" | "dismissed" | "escalated";

export interface ShapFactor {
  feature: string;
  label: string;
  value: number;
  contribution: number;
  absImpact: number;
  direction: "risk" | "baseline";
}

export interface OriginHop {
  hopOrder: number;
  timestamp: string;
  deltaMs: number;
  nodeId: string;
  ipAddress: string;
  country: string;
  asn: string;
  eventType: string;
  latencyMs: number;
  userAgent: string;
}

export interface OriginTrace {
  status: string;
  txId: string;
  originNodeId: string;
  originIp: string;
  originAsn: string;
  originCountry: string;
  originEvent: string;
  userAgent: string;
  firstObservedUtc: string;
  totalObservers: number;
  originConfidencePct: number;
  totalPropagationDurationMs: number;
  timeline: OriginHop[];
}

export interface ScoredTransaction {
  txId: string;
  rank: number;
  timestamp: string;
  blockHeight: number;
  amountBtc: number;
  feeBtc: number;
  feeRateSatVb: number;
  sizeVbytes: number;
  inputCount: number;
  outputCount: number;
  isRbf: boolean;
  senderAddresses: string[];
  receiverAddresses: string[];
  sender: string;
  receiver: string;
  riskScore: number;
  rawScore: number;
  riskTier: RiskTier;
  anomalous: boolean;
  pattern: string;
  networkCorrelated: boolean;
  observedNodeCount: number;
  firstSeenTimestamp: string;
  confirmationDelaySec: number;
  propagationSpreadMs: number;
  meanLatencyMs: number;
  earliestIp: string;
  earliestNodeId: string;
  earliestAsn: string;
  earliestCountry: string;
  earliestEvent: string;
  isTorProxy: boolean;
  isBulletproof: boolean;
  burstVelocity: number;
  correlationStatus: string;
  relayIps: string[];
  relayAsns: string[];
  relayCountries: string[];
  factors: ShapFactor[];
  narrativeBullets: string[];
  summaryText: string;
  featureVector: Record<string, number>;
  originTrace: OriginTrace | null;
}

export interface GraphNode {
  id: string;
  type: "transaction" | "address" | "network_ip";
  label: string;
  fullId: string;
  riskScore?: number;
  riskTier?: RiskTier;
  amountBtc?: number;
  pattern?: string;
  isAnomaly?: boolean;
  addressType?: string;
  asn?: string;
  country?: string;
  isTor?: boolean;
  isBulletproof?: boolean;
  degree: number;
}

export interface GraphEdge {
  source: string;
  target: string;
  type: "input_spend" | "output_transfer" | "broadcast_origin" | string;
  amountBtc?: number;
  latencyMs?: number;
}

export interface PeelingChainStep {
  step: number;
  sender: string;
  txId: string;
  amountBtc: number;
  anomalyScore: number;
  riskTier: RiskTier;
  receivers: string[];
}

export interface PeelingChain {
  startAddress: string;
  hopCount: number;
  totalBtc: number;
  maxScore: number;
  steps: PeelingChainStep[];
}

export interface WalletProfile {
  address: string;
  txCount: number;
  flaggedTxs: number;
  totalBtc: number;
  maxRiskScore: number;
  meanRiskScore: number;
  senderCount: number;
  receiverCount: number;
  dominantTier: RiskTier;
  dominantPattern: string;
  riskRank: number;
}

export interface AnalyticsBundle {
  walletProfiles: WalletProfile[];
  temporalHeatmap: {
    tiers: RiskTier[];
    hours: number[];
    matrix: number[][];
  };
  radarComparison: Array<{
    metric: string;
    suspiciousNorm: number;
    normalNorm: number;
    suspiciousRaw: number;
    normalRaw: number;
  }>;
  feeDistribution: Array<{
    binLabel: string;
    binStart: number;
    binEnd: number;
    suspiciousCount: number;
    normalCount: number;
    suspiciousPct: number;
    normalPct: number;
  }>;
  patternDistribution: Array<{
    tier: RiskTier;
    count: number;
    totalBtc: number;
    patterns: Array<{ pattern: string; count: number; totalBtc: number }>;
  }>;
  propagationScatter: Array<{
    txId: string;
    spreadMs: number;
    riskScore: number;
    amountBtc: number;
    riskTier: RiskTier;
    pattern: string;
    earliestIp: string;
    earliestCountry: string;
  }>;
  geoOrigins: Array<{
    countryCode: string;
    countryName: string;
    lat: number;
    lon: number;
    txCount: number;
    avgScore: number;
    maxScore: number;
    totalBtc: number;
    hasCritical: boolean;
  }>;
  sankeyFlow: {
    nodes: Array<{ id: string; label: string; kind: "sender" | "transaction" | "receiver"; tier?: RiskTier }>;
    links: Array<{ source: number; target: number; value: number; txId: string; tier: RiskTier }>;
  };
  ipClusters: Array<{
    clusterType: string;
    clusterKey: string;
    txCount: number;
    totalAmountBtc: number;
    maxRiskScore: number;
    country: string;
    asn: string;
    isAnonymizer: boolean;
    riskFlag: string;
    txIds: string[];
  }>;
  asnClusters: Array<{
    clusterType: string;
    clusterKey: string;
    txCount: number;
    totalAmountBtc: number;
    maxRiskScore: number;
    uniqueIps: number;
    countries: string[];
    txIds: string[];
  }>;
}

export interface CaseReview {
  txId: string;
  status: ReviewStatus;
  note: string;
  bookmarked: boolean;
  updatedAt: string;
}

export interface CaseActivity {
  text: string;
  at: string;
  caseId?: string;
  caseTitle?: string;
}

export interface CaseSummary {
  id: string;
  title: string;
  description: string;
  status: "open" | "closed";
  investigator: string;
  organization: string;
  createdAt: string;
  updatedAt: string;
  evidenceFingerprint?: string;
  evidenceSourceLabel?: string;
  transactionCount: number;
  anomalyCount: number;
  criticalCount: number;
  correlationRatePct: number;
  reviewedCount: number;
  bookmarkedCount: number;
  noteCount: number;
}

export interface CaseRecord {
  id: string;
  title: string;
  description: string;
  status: "open" | "closed";
  investigator: string;
  organization: string;
  createdAt: string;
  updatedAt: string;
  evidenceFingerprint?: string;
  evidenceSourceLabel?: string;
  reviews: CaseReview[];
  notes: CaseActivity[];
  activity: CaseActivity[];
  analysis?: {
    analyzedAt: string;
    transactionCount: number;
    anomalyCount: number;
    telemetry: {
      totalTxs: number;
      matchedTxs: number;
      unmatchedTxs: number;
      correlationRatePct: number;
      totalNetworkLogs: number;
      uniqueOriginIps: number;
      uniqueCountries: number;
      torProxyBroadcasts: number;
      bulletproofBroadcasts: number;
      avgPropagationSpreadMs: number;
      avgConfirmationDelaySec: number;
      criticalCount: number;
      highCount: number;
      mediumCount: number;
      lowCount: number;
      normalCount: number;
      anomaliesCount: number;
      suspiciousVolumeBtc: number;
      totalVolumeBtc: number;
      contamination: number;
    };
    validation: {
      isValid: boolean;
      txCount: number;
      netLogCount: number;
      matchedTxIds: number;
      coveragePercentage: number;
      uniqueSenders: number;
      uniqueReceivers: number;
      uniqueIps: number;
      uniqueAsns: number;
      uniqueNodes: number;
      temporalSpanHours: number;
      warnings: string[];
      errors: string[];
    };
    transactions: ScoredTransaction[];
    graph: {
      metrics: {
        totalNodes: number;
        totalEdges: number;
        addressNodes: number;
        txNodes: number;
        networkIpNodes: number;
        density: number;
        connectedComponents: number;
        topHubAddresses: Array<{ address: string; degree: number }>;
      };
      nodes: GraphNode[];
      edges: GraphEdge[];
      peelingChains: PeelingChain[];
    };
    analytics: AnalyticsBundle;
    warnings: string[];
  };
}

export interface OverviewResponse {
  cases: number;
  openCases: number;
  transactions: number;
  anomalies: number;
  reviewed: number;
  bookmarked: number;
  activity: CaseActivity[];
}

export interface SampleFileInfo {
  filename: string;
  label: string;
  description: string;
  rows: string;
  sizeBytes: number;
  downloadUrl: string;
}
