import {
  Engagement,
  EndpointRecord,
  Finding,
  LiveScanStatus,
  RetestResult,
  ScopeCheckResult,
  DiagnosticsHealth,
  SystemSettings,
} from '../types';
import { parseErrorResponse } from '../utils/errorParser';

const API_BASE = '/api';

export const api = {
  // Targets
  async listTargets(): Promise<Engagement[]> {
    const res = await fetch(`${API_BASE}/targets`);
    if (!res.ok) {
      const msg = await parseErrorResponse(res, 'Failed to fetch targets');
      throw new Error(msg);
    }
    return res.json();
  },

  async createTarget(data: {
    name: string;
    description: string;
    raw_target: string;
    allow_subdomains: boolean;
    allow_private_network: boolean;
    allowed_ports: number[];
    additional_hostnames?: string[];
    environment?: string;
    analyst_name?: string;
    authorization_basis?: string;
    permitted_methods?: string[];
  }): Promise<Engagement> {
    const res = await fetch(`${API_BASE}/targets`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data),
    });
    if (!res.ok) {
      const msg = await parseErrorResponse(res, 'Target creation failed');
      throw new Error(msg);
    }
    return res.json();
  },

  async authorizeTarget(
    engagementId: string,
    analystName: string,
    authorizationBasis: string = 'Owner Consent',
    permittedMethods: string[] = ['passive_recon', 'active_web', 'api_probing']
  ): Promise<Engagement> {
    const res = await fetch(`${API_BASE}/targets/${engagementId}/authorize`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        analyst_name: analystName,
        confirmed: true,
        authorization_basis: authorizationBasis,
        permitted_methods: permittedMethods,
      }),
    });
    if (!res.ok) {
      const msg = await parseErrorResponse(res, 'Authorization failed');
      throw new Error(msg);
    }
    return res.json();
  },

  async deleteTarget(engagementId: string): Promise<void> {
    const res = await fetch(`${API_BASE}/targets/${engagementId}`, { method: 'DELETE' });
    if (!res.ok) {
      const msg = await parseErrorResponse(res, 'Failed to delete target');
      throw new Error(msg);
    }
  },

  // Scans
  async startScan(data: {
    engagement_id: string;
    max_depth: number;
    max_pages: number;
    rate_limit_rps: number;
    confirmed_authorized: boolean;
  }): Promise<LiveScanStatus> {
    const res = await fetch(`${API_BASE}/scans/start`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data),
    });
    if (!res.ok) {
      const msg = await parseErrorResponse(res, 'Failed to start scan');
      throw new Error(msg);
    }
    return res.json();
  },

  async getLiveScanStatus(): Promise<LiveScanStatus> {
    const res = await fetch(`${API_BASE}/scans/status`);
    if (!res.ok) {
      const msg = await parseErrorResponse(res, 'Failed to fetch scan status');
      throw new Error(msg);
    }
    return res.json();
  },

  async cancelScan(): Promise<LiveScanStatus> {
    const res = await fetch(`${API_BASE}/scans/cancel`, { method: 'POST' });
    if (!res.ok) {
      const msg = await parseErrorResponse(res, 'Failed to cancel scan');
      throw new Error(msg);
    }
    return res.json();
  },

  async getScanHistory(engagementId: string): Promise<any[]> {
    const res = await fetch(`${API_BASE}/scans/history/${engagementId}`);
    if (!res.ok) {
      const msg = await parseErrorResponse(res, 'Failed to fetch scan history');
      throw new Error(msg);
    }
    return res.json();
  },

  // Routes
  async getRoutes(engagementId: string, search?: string, method?: string): Promise<EndpointRecord[]> {
    const params = new URLSearchParams({ engagement_id: engagementId });
    if (search) params.append('search', search);
    if (method) params.append('method', method);
    const res = await fetch(`${API_BASE}/routes?${params.toString()}`);
    if (!res.ok) {
      const msg = await parseErrorResponse(res, 'Failed to fetch endpoints');
      throw new Error(msg);
    }
    return res.json();
  },

  async importOpenApi(engagementId: string, specContent: string): Promise<{ success: boolean; imported_count: number; message: string }> {
    const res = await fetch(`${API_BASE}/routes/import-openapi`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ engagement_id: engagementId, spec_content: specContent }),
    });
    if (!res.ok) {
      const msg = await parseErrorResponse(res, 'Failed to import OpenAPI spec');
      throw new Error(msg);
    }
    return res.json();
  },

  // Findings
  async listFindings(params?: {
    engagement_id?: string;
    severity?: string;
    status?: string;
    search?: string;
  }): Promise<Finding[]> {
    const query = new URLSearchParams();
    if (params?.engagement_id) query.append('engagement_id', params.engagement_id);
    if (params?.severity) query.append('severity', params.severity);
    if (params?.status) query.append('status', params.status);
    if (params?.search) query.append('search', params.search);

    const res = await fetch(`${API_BASE}/findings?${query.toString()}`);
    if (!res.ok) {
      const msg = await parseErrorResponse(res, 'Failed to fetch findings');
      throw new Error(msg);
    }
    return res.json();
  },

  async getFinding(findingId: string): Promise<Finding> {
    const res = await fetch(`${API_BASE}/findings/${findingId}`);
    if (!res.ok) {
      const msg = await parseErrorResponse(res, `Failed to fetch finding ${findingId}`);
      throw new Error(msg);
    }
    return res.json();
  },

  async updateFindingStatus(findingId: string, status: string, notes?: string): Promise<Finding> {
    const res = await fetch(`${API_BASE}/findings/${findingId}/status`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status, notes: notes || '' }),
    });
    if (!res.ok) {
      const msg = await parseErrorResponse(res, 'Failed to update finding status');
      throw new Error(msg);
    }
    return res.json();
  },

  // Retest
  async retestFinding(findingId: string, analystNote?: string): Promise<RetestResult> {
    const res = await fetch(`${API_BASE}/retest/${findingId}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ analyst_note: analystNote || '' }),
    });
    if (!res.ok) {
      const msg = await parseErrorResponse(res, 'Retest execution failed');
      throw new Error(msg);
    }
    return res.json();
  },

  // Reports
  getReportUrl(engagementId: string, format: 'pdf' | 'html' | 'json' | 'markdown'): string {
    return `${API_BASE}/reports/${engagementId}/${format}`;
  },

  // Diagnostics & Scope
  async checkScope(data: {
    target_url: string;
    candidate_url: string;
    allow_subdomains: boolean;
    allow_private_network: boolean;
    allowed_ports: number[];
  }): Promise<ScopeCheckResult> {
    const res = await fetch(`${API_BASE}/diagnostics/scope-check`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data),
    });
    if (!res.ok) {
      const msg = await parseErrorResponse(res, 'Scope check failed');
      throw new Error(msg);
    }
    return res.json();
  },

  async getDiagnostics(): Promise<DiagnosticsHealth> {
    const res = await fetch(`${API_BASE}/diagnostics/health`);
    if (!res.ok) {
      const msg = await parseErrorResponse(res, 'Health check failed');
      throw new Error(msg);
    }
    return res.json();
  },

  // Settings
  async getSettings(): Promise<SystemSettings> {
    const res = await fetch(`${API_BASE}/settings`);
    if (!res.ok) {
      const msg = await parseErrorResponse(res, 'Failed to fetch settings');
      throw new Error(msg);
    }
    return res.json();
  },

  // Security Tool Adapters (Phase 4A)
  async getAdapterStatuses(): Promise<import('../types').AdapterStatus[]> {
    const res = await fetch(`${API_BASE}/recon/adapters/status`);
    if (!res.ok) {
      const msg = await parseErrorResponse(res, 'Failed to fetch adapter statuses');
      throw new Error(msg);
    }
    return res.json();
  },

  // Dashboard Overview
  async getDashboardOverview(): Promise<import('../types').DashboardOverview> {
    const res = await fetch(`${API_BASE}/dashboard/overview`);
    if (!res.ok) {
      const msg = await parseErrorResponse(res, 'Failed to fetch dashboard overview');
      throw new Error(msg);
    }
    return res.json();
  },

  // Bug Bounty Programs
  async listPrograms(): Promise<import('../types').Program[]> {
    const res = await fetch(`${API_BASE}/programs`);
    if (!res.ok) {
      const msg = await parseErrorResponse(res, 'Failed to fetch programs');
      throw new Error(msg);
    }
    return res.json();
  },

  async createProgram(data: {
    name: string;
    description?: string;
    platform?: string;
    policy_url?: string;
    contact_email?: string;
  }): Promise<import('../types').Program> {
    const res = await fetch(`${API_BASE}/programs`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data),
    });
    if (!res.ok) {
      const msg = await parseErrorResponse(res, 'Failed to create program');
      throw new Error(msg);
    }
    return res.json();
  },

  async deleteProgram(programId: string): Promise<void> {
    const res = await fetch(`${API_BASE}/programs/${programId}`, {
      method: 'DELETE',
    });
    if (!res.ok) {
      const msg = await parseErrorResponse(res, 'Failed to delete program');
      throw new Error(msg);
    }
  },

  async importProgramScope(
    programId: string,
    scopeText: string,
    environment: string = 'production'
  ): Promise<any> {
    const res = await fetch(`${API_BASE}/programs/${programId}/import-scope`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        scope_text: scopeText,
        environment,
      }),
    });
    if (!res.ok) {
      const msg = await parseErrorResponse(res, 'Failed to import scope');
      throw new Error(msg);
    }
    return res.json();
  },

  async exportProgramScope(programId: string): Promise<any> {
    const res = await fetch(`${API_BASE}/programs/${programId}/export-scope`);
    if (!res.ok) {
      const msg = await parseErrorResponse(res, 'Failed to export scope');
      throw new Error(msg);
    }
    return res.json();
  },

  // Managed Security Toolchain
  async listManagedTools(): Promise<import('../types').ManagedTool[]> {
    const res = await fetch(`${API_BASE}/tools`);
    if (!res.ok) {
      const msg = await parseErrorResponse(res, 'Failed to fetch managed tools');
      throw new Error(msg);
    }
    return res.json();
  },

  async previewToolInstall(toolName: string): Promise<any> {
    const res = await fetch(`${API_BASE}/tools/${toolName}/preview`, {
      method: 'POST',
    });
    if (!res.ok) {
      const msg = await parseErrorResponse(res, `Failed to preview installation of ${toolName}`);
      throw new Error(msg);
    }
    return res.json();
  },

  async installTool(toolName: string, confirm: boolean): Promise<any> {
    const res = await fetch(`${API_BASE}/tools/${toolName}/install`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ confirm }),
    });
    if (!res.ok) {
      const msg = await parseErrorResponse(res, `Failed to install ${toolName}`);
      throw new Error(msg);
    }
    return res.json();
  },

  // AI-Assisted Analysis
  async getAIStatus(): Promise<import('../types').AIStatus> {
    const res = await fetch(`${API_BASE}/ai/status`);
    if (!res.ok) {
      const msg = await parseErrorResponse(res, 'Failed to fetch AI status');
      throw new Error(msg);
    }
    return res.json();
  },

  async analyzeFindingAI(findingId: string): Promise<import('../types').AIAnalysis> {
    const res = await fetch(`${API_BASE}/ai/analyze-finding/${findingId}`, {
      method: 'POST',
    });
    if (!res.ok) {
      const msg = await parseErrorResponse(res, 'Failed to analyze finding with AI');
      throw new Error(msg);
    }
    return res.json();
  },

  async assessFalsePositiveAI(findingId: string): Promise<import('../types').AIFalsePositiveAssessment> {
    const res = await fetch(`${API_BASE}/ai/false-positive/${findingId}`, {
      method: 'POST',
    });
    if (!res.ok) {
      const msg = await parseErrorResponse(res, 'Failed to assess false positive with AI');
      throw new Error(msg);
    }
    return res.json();
  },

  async getRemediationAI(findingId: string): Promise<import('../types').AIRemediation> {
    const res = await fetch(`${API_BASE}/ai/remediation/${findingId}`, {
      method: 'POST',
    });
    if (!res.ok) {
      const msg = await parseErrorResponse(res, 'Failed to generate AI remediation');
      throw new Error(msg);
    }
    return res.json();
  },

  async assessPriorityAI(findingId: string, assetCriticality = 'high'): Promise<import('../types').AIPriority> {
    const res = await fetch(`${API_BASE}/ai/priority/${findingId}?asset_criticality=${encodeURIComponent(assetCriticality)}`, {
      method: 'POST',
    });
    if (!res.ok) {
      const msg = await parseErrorResponse(res, 'Failed to score priority with AI');
      throw new Error(msg);
    }
    return res.json();
  },

  async draftReportSummaryAI(payload: {
    program_name: string;
    target_url: string;
    findings_count: number;
    critical_count: number;
    high_count: number;
  }): Promise<{ summary: string; is_ai_generated: boolean; provider: string }> {
    const res = await fetch(`${API_BASE}/ai/draft-report-summary`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (!res.ok) {
      const msg = await parseErrorResponse(res, 'Failed to draft AI report summary');
      throw new Error(msg);
    }
    return res.json();
  },

  // Target Lifecycle
  async toggleArchiveTarget(engagementId: string, archived: boolean): Promise<Engagement> {
    const res = await fetch(`${API_BASE}/targets/${engagementId}/archive?archived=${archived}`, {
      method: 'PATCH',
    });
    if (!res.ok) {
      const msg = await parseErrorResponse(res, 'Failed to update target archive status');
      throw new Error(msg);
    }
    return res.json();
  },

  async revokeAuthorization(engagementId: string, reason: string): Promise<Engagement> {
    const res = await fetch(`${API_BASE}/targets/${engagementId}/revoke`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ reason }),
    });
    if (!res.ok) {
      const msg = await parseErrorResponse(res, 'Failed to revoke authorization');
      throw new Error(msg);
    }
    return res.json();
  },
};
