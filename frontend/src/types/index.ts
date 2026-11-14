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
  wildcard_patterns?: string[];
  excluded_patterns?: string[];
  ip_ranges?: string[];
  environment?: 'production' | 'staging' | 'development' | 'local-lab' | string;
  archived?: boolean;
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
  revoked?: boolean;
  revoked_at?: string | null;
  revocation_reason?: string | null;
}

export interface Program {
  program_id: string;
  name: string;
  description: string;
  platform: string;
  policy_url?: string | null;
  contact_email?: string | null;
  created_at: string;
  owner_id: string;
  targets_count?: number;
}

export interface Engagement {
  engagement_id: string;
  program_id?: string | null;
  name: string;
  description: string;
  created_at: string;
  status: string;
  is_authorized: boolean;
  archived?: boolean;
  target_definition: TargetDefinition;
  authorization: AuthorizationRecord | null;
}

export interface WorkspaceMetrics {
  registered_programs: number;
  authorized_targets: number;
  pending_scope_verification: number;
  discovered_assets: number;
  active_assessments: number;
}

export interface ReconMetrics {
  subdomains_discovered: number;
  dns_records: number;
  live_hosts: number;
  open_ports: number;
  technologies_detected: number;
  discovered_endpoints: number;
}

export interface VulnerabilityMetrics {
  assessments_running: number;
  assessments_completed: number;
  assessments_failed: number;
  total_findings: number;
  findings_by_severity: Record<string, number>;
  findings_awaiting_verification: number;
  confirmed_findings: number;
  resolved_findings: number;
  unique_root_causes?: number;
  primary_findings?: number;
}

export interface DashboardOverview {
  workspace: WorkspaceMetrics;
  reconnaissance: ReconMetrics;
  vulnerability_assessment: VulnerabilityMetrics;
  is_empty_workspace: boolean;
  recent_targets: Array<{
    engagement_id: string;
    name: string;
    hostname: string;
    normalized_url: string;
    environment: string;
    is_authorized: boolean;
    created_at: string;
  }>;
  recent_findings: Array<{
    finding_id: string;
    engagement_id: string;
    title: string;
    severity: string;
    status: string;
    cwe_id: string | null;
    first_observed: string;
  }>;
  recent_runs: Array<{
    assessment_id: string;
    engagement_id: string;
    started_at: string;
    completed_at: string;
    total_endpoints: number;
    total_checks_executed: number;
    status: string;
  }>;
}

export interface ManagedTool {
  name: string;
  display_name: string;
  executable_path: string | null;
  is_installed: boolean;
  installed_version: string | null;
  required_version: string;
  health_status: 'active' | 'unavailable' | 'degraded';
  last_verification: string | null;
  installation_source: string;
  license: string;
  capabilities: string[];
  notes: string;
  dependencies: string[];
  is_native: boolean;
}

export interface AIStatus {
  is_available: boolean;
  active_provider: string;
  message: string;
  supported_capabilities: string[];
}

export interface AIAnalysis {
  finding_id: string;
  technical_explanation: string;
  impact_analysis: string;
  safe_verification_steps: string[];
  remediation_recommendations: string[];
  priority_assessment: string;
  is_ai_generated: boolean;
  provider: string;
}

export interface AIFalsePositiveAssessment {
  finding_id: string;
  is_likely_false_positive: boolean;
  confidence_score: number;
  risk_factors: string[];
  false_positive_indicators: string[];
  missing_evidence: string[];
  triage_verdict: string;
  analyst_action_recommendation: string;
  is_ai_generated: boolean;
  provider: string;
}

export interface AIRemediation {
  finding_id: string;
  title: string;
  framework_recommendations: Record<string, string>;
  configuration_steps: string[];
  safe_verification_command: string;
  is_ai_generated: boolean;
  provider: string;
}

export interface AIPriority {
  finding_id: string;
  original_severity: string;
  recommended_priority: string;
  business_impact: string;
  exploitability_context: string;
  justification: string;
  is_ai_generated: boolean;
  provider: string;
}

export interface EvidenceItem {
  evidence_id: string;
  url: string;
  snippet: string;
  recorded_at: string;
  response_status?: number | null;
  method?: string;
  headers_snippet?: string | null;
}

export interface Finding {
  finding_id: string;
  engagement_id: string;
  rule_id: string;
  title: string;
  description: string;
  category: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low' | 'Informational';
  confidence: 'Confirmed' | 'Likely' | 'High' | 'Medium' | 'Low' | 'Informational' | 'Needs Manual Verification';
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
  root_cause_id?: string | null;
  root_cause_title?: string | null;
  is_primary?: boolean;
  correlated_finding_ids?: string[];
  environmental_context?: string | null;
  owasp_category?: string | null;
  wstg_id?: string | null;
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
