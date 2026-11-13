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

  async runTool(
    engagementId: string,
    toolName: string,
    params: { ports?: number[]; rate_limit?: number; timeout?: number }
  ): Promise<import('../types').ToolRunResult> {
    const res = await fetch(`${API_BASE}/recon/${engagementId}/tools/${toolName}/run`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(params),
    });
    if (!res.ok) {
      const msg = await parseErrorResponse(res, `Failed to run ${toolName}`);
      throw new Error(msg);
    }
    return res.json();
  },
};
