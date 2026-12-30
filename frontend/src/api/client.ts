import type {
  AuditLogEntry,
  Finding,
  HealthStatus,
  ReportRecord,
  Scan,
} from "../types";

const API_BASE = (import.meta.env.VITE_API_BASE_URL || "").replace(/\/$/, "");

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, init);
  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try {
      const data = await res.json();
      if (data?.detail) {
        detail = typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail);
      }
    } catch {
      // ignore JSON parse failure
    }
    throw new Error(detail);
  }
  if (res.status === 204) {
    return undefined as T;
  }
  return res.json() as Promise<T>;
}

export const api = {
  getHealth: () => request<HealthStatus>("/api/health"),

  listScans: () => request<Scan[]>("/api/scans"),

  getScan: (scanId: string) => request<Scan>(`/api/scans/${scanId}`),

  uploadApk: (file: File, authorizationConfirmed: boolean, confirmationText: string) => {
    const form = new FormData();
    form.append("file", file);
    form.append("authorization_confirmed", String(authorizationConfirmed));
    form.append("confirmation_text", confirmationText);
    return request<Scan>("/api/scans/upload", { method: "POST", body: form });
  },

  startScan: (scanId: string) =>
    request<Scan>(`/api/scans/${scanId}/start`, { method: "POST" }),

  uploadSource: (
    files: Array<{ filename: string; content: string }>,
    authorizationConfirmed: boolean,
    confirmationText: string
  ) =>
    request<Scan>("/api/scans/upload-source", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        files,
        authorization_confirmed: authorizationConfirmed,
        confirmation_text: confirmationText,
      }),
    }),

  runPracticeDemo: (authorizationConfirmed: boolean, confirmationText: string) =>
    request<Scan>("/api/scans/demo-practice", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        authorization_confirmed: authorizationConfirmed,
        confirmation_text: confirmationText,
      }),
    }),

  getPracticeDemoDownloadUrl: () => `${API_BASE}/api/scans/demo-practice/download`,

  deleteScan: (scanId: string) =>
    request<void>(`/api/scans/${scanId}`, { method: "DELETE" }),

  listFindings: (scanId: string, severity?: string) => {
    const q = severity ? `?severity=${encodeURIComponent(severity)}` : "";
    return request<Finding[]>(`/api/scans/${scanId}/findings${q}`);
  },

  getFinding: (findingId: string) =>
    request<Finding>(`/api/findings/${findingId}`),

  requestLlmRemediation: (findingId: string, codeSnippet: string) =>
    request<{ finding_id: string; enabled: boolean; suggestion: string }>(
      `/api/findings/${findingId}/llm-remediate`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code_snippet: codeSnippet }),
      }
    ),

  generateReport: (scanId: string, format: "markdown" | "pdf") =>
    request<ReportRecord>(`/api/scans/${scanId}/reports`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ format }),
    }),

  listReports: (scanId: string) =>
    request<ReportRecord[]>(`/api/scans/${scanId}/reports`),

  getReportDownloadUrl: (scanId: string, reportId: string) =>
    `${API_BASE}/api/scans/${scanId}/reports/${reportId}/download`,

  listAuditLogs: () => request<AuditLogEntry[]>("/api/audit?limit=100"),
};
