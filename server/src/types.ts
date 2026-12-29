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
  analysis?: Record<string, any> & {
    analyzedAt: string;
    transactionCount: number;
    anomalyCount: number;
    telemetry: Record<string, any>;
    validation: Record<string, any>;
    transactions: ScoredTransaction[];
    graph: Record<string, any>;
    analytics: Record<string, any>;
    warnings: string[];
  };
}
