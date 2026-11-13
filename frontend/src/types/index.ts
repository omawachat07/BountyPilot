export interface TargetDefinition {
  raw_target: string;
  normalized_url: string;
  scheme: string;
  hostname: string;
  port: number;
  path: string;
  allow_subdomains: boolean;
  allow_private_network: boolean;
  allowed_ports: number[];
  additional_hostnames?: string[];
  environment?: 'production' | 'staging' | 'development' | 'local-lab' | string;
}

export interface AuthorizationRecord {
  record_id: string;
  analyst_name: string;
  target_summary: string;
  acknowledged_at: string;
  assertion_text: string;
  authorization_basis?: string;
  permitted_methods?: string[];
  starts_at?: string | null;
  expires_at?: string | null;
}

export interface Engagement {
  engagement_id: string;
  name: string;
  description: string;
  created_at: string;
  status: string;
  is_authorized: boolean;
  target_definition: TargetDefinition;
  authorization: AuthorizationRecord | null;
}

export interface EvidenceItem {
  evidence_id: string;
  url: string;
  snippet: string;
  recorded_at: string;
}

export interface Finding {
  finding_id: string;
  engagement_id: string;
  rule_id: string;
  title: string;
  description: string;
  category: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low' | 'Informational';
  confidence: 'Confirmed' | 'High' | 'Medium' | 'Low' | 'Needs Manual Verification';
  affected_urls: string[];
  evidence_items: EvidenceItem[];
  detection_method: string;
  reproduction_steps: string;
  impact: string;
  remediation: string;
  cwe_id: string | null;
  heuristic_score: number;
  status: 'Open' | 'Accepted Risk' | 'Resolved' | 'False Positive';
  first_observed: string;
  last_observed: string;
  manual_review_notes: string | null;
  status_notes: string | null;
}

export interface EndpointRecord {
  endpoint_id: string;
  engagement_id: string;
  url: string;
  method: string;
  status_code: number;
  content_type: string;
  byte_size: number;
  response_time_ms: number;
  depth: number;
  parent_url: string | null;
  discovered_at: string;
  discovered_links: string[];
}

export interface LiveScanStatus {
  is_running: boolean;
  engagement_id: string | null;
  stage: string;
  progress_percent: number;
  endpoints_discovered: number;
  checks_completed: number;
  findings_count: number;
  current_url: string | null;
  error_message: string | null;
}

export interface RetestResult {
  finding_id: string;
  previous_status: string;
  new_status: string;
  outcome: 'RESOLVED' | 'PERSISTS' | 'CANNOT_VERIFY';
  timestamp: string;
  endpoint_url: string;
  previous_evidence: string[];
  new_evidence: string;
  details: Record<string, unknown>;
}

export interface ScopeCheckResult {
  allowed: boolean;
  reason: string;
  target_hostname: string;
  candidate_hostname: string;
  candidate_port: number;
  is_private_ip: boolean;
  is_cloud_metadata: boolean;
}

export interface DiagnosticsHealth {
  status: string;
  version: string;
  engine: string;
  database_ok: boolean;
  total_engagements: number;
  total_findings: number;
  total_endpoints: number;
  rate_limiting_enforced: boolean;
  dns_rebinding_defense: boolean;
  ssrf_defense: boolean;
}

export interface SystemSettings {
  version: string;
  permitted_http_methods: string[];
  default_max_depth: number;
  default_max_pages: number;
  default_rate_limit_rps: number;
  max_rate_limit_rps: number;
  timeout_seconds: number;
  max_response_bytes: number;
  cloud_metadata_blocked: string[];
  redacted_headers: string[];
}

export interface AdapterStatus {
  name: string;
  display_name: string;
  available: boolean;
  version: string | null;
  path: string | null;
  supported_versions: string;
  is_optional: boolean;
  reason: string;
}

export interface ToolRunResult {
  tool: string;
  status: string;
  target: string;
  exit_code: number | null;
  duration_seconds: number;
  items_count: number;
  error_message: string | null;
}
