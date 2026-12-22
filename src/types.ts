export type RiskLevel = 'low' | 'suspicious' | 'high';

export interface DnsResult {
  submittedDomain: string;
  rootDomain: string;
  subdomains: string[];
  subLabels?: string[];
  tld: string | null;
  isIpAddress: boolean;
  aRecords: string[];
  aaaaRecords: string[];
  mxRecords: string[];
  nsRecords: string[];
  txtRecords: string[];
  cnameRecords: string[];
  blockedPrivateIps: string[];
  dnsRebindingBlocked: boolean;
  lookupStatus: string;
}

export interface IpIntelRecord {
  ip: string;
  version: 'IPv4' | 'IPv6';
  asn: string | null;
  asnOrg: string | null;
  isp: string | null;
  hostingProvider: string | null;
  country: string | null;
  countryCode: string | null;
  region: string | null;
  city: string | null;
  isHosting: boolean;
  isProxy: boolean;
  isVpn: boolean;
  source?: string;
  dataAvailable: boolean;
  blocked?: boolean;
  reason?: string;
  domains?: string[];
  scanIds?: string[];
  maxRiskScore?: number;
  lastSeen?: string;
  isDemo?: boolean;
}

export interface IndicatorItem {
  id: string;
  name: string;
  detected: boolean;
  status: 'triggered' | 'clear' | 'unavailable';
  explanation: string;
  riskContribution: number;
  maxContribution: number;
  evidence: string[];
  confidence: 'high' | 'medium' | 'low' | 'unavailable';
  dataAvailability: 'available' | 'partial' | 'unavailable';
}

export interface ExplainableResult {
  riskScore: number;
  riskLevel: RiskLevel;
  triggeredCount: number;
  totalIndicators: number;
  heuristicDisclaimer: string;
  indicators: IndicatorItem[];
}

export interface ThreatIntelProvider {
  provider: string;
  target?: string | null;
  available: boolean;
  status: string;
  reputation: string;
  summary: string;
  maliciousCount?: number | null;
  suspiciousCount?: number | null;
  abuseConfidenceScore?: number | null;
  matches?: string[];
}

export interface ThreatIntelSummary {
  providers: ThreatIntelProvider[];
  configuredCount: number;
  availableCount: number;
  domainReputation: string;
  ipReputation: string;
  summary: string;
}

export type GraphNodeType =
  | 'submitted_domain'
  | 'root_domain'
  | 'subdomain'
  | 'ipv4'
  | 'ipv6'
  | 'dns_record'
  | 'hosting_provider'
  | 'isp'
  | 'asn';

export interface GraphNode {
  id: string;
  type: GraphNodeType;
  label: string;
  meta: Record<string, unknown>;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  label: string;
  relationType: string;
}

export interface RelationshipGraph {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

export interface TimelineChange {
  field: string;
  previous: string;
  current: string;
  observedAt?: string;
  scanId?: string;
}

export interface DomainObservation {
  id: string;
  scanId: string;
  domain: string;
  aRecords: string[];
  aaaaRecords: string[];
  ips: string[];
  asn: string | null;
  hostingProvider: string | null;
  domainReputation: string;
  ipReputation: string;
  threatIntelSummary: string;
  riskScore: number;
  isDemo: boolean;
  observedAt: string;
  observationKind: 'historical' | 'latest_recorded';
  changesFromPrevious: TimelineChange[];
  hasChanges: boolean;
}

export interface DomainTimeline {
  domain: string;
  totalObservations: number;
  hasHistoricalData: boolean;
  observations: DomainObservation[];
  changesSummary: TimelineChange[];
}

export interface ScanRecord {
  id: string;
  url: string;
  normalizedUrl: string;
  submittedDomain: string;
  rootDomain: string;
  subdomains: string[];
  protocol: string;
  riskScore: number;
  riskLevel: RiskLevel;
  isDemo: boolean;
  dns: DnsResult;
  ipIntel: IpIntelRecord[];
  indicators: ExplainableResult;
  threatIntel: ThreatIntelSummary;
  relationshipGraph: RelationshipGraph;
  redirectInfo: {
    checked: boolean;
    redirected?: boolean;
    destination?: string | null;
    destinationSafe?: boolean | null;
    validationNote?: string;
    note?: string;
  };
  createdAt: string;
  timeline?: DomainTimeline;
}

export interface DashboardData {
  stats: {
    totalScans: number;
    lowSuspicionCount: number;
    suspiciousCount: number;
    highRiskCount: number;
    uniqueIps: number;
    uniqueAsns: number;
    feedsAvailableScans: number;
  };
  riskDistribution: Array<{ level: RiskLevel; label: string; count: number }>;
  ipOverview: Array<{
    ip: string;
    version: string;
    asn: string | null;
    hostingProvider: string | null;
    isp: string | null;
    country: string | null;
    countryCode: string | null;
    city: string | null;
    dataAvailable: boolean;
    seenInScans: number;
    lastSeen: string;
    domains: string[];
  }>;
  recentScans: ScanRecord[];
  featuredGraph: RelationshipGraph;
  featuredGraphDomain: string | null;
  recentTimelines: DomainTimeline[];
  observedDomains: Array<{
    domain: string;
    observation_count: number;
    last_observed: string;
    first_observed: string;
    has_demo: number;
  }>;
}

export interface PublicSettings {
  virustotal_api_key: { configured: boolean; masked: string; updatedAt: string };
  abuseipdb_api_key: { configured: boolean; masked: string; updatedAt: string };
  safe_browsing_api_key: { configured: boolean; masked: string; updatedAt: string };
  ipinfo_token: { configured: boolean; masked: string; updatedAt: string };
  dns_timeout_ms: string;
  api_timeout_ms: string;
  demo_mode_enabled: string;
}
