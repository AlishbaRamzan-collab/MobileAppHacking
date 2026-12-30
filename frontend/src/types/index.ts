export type SeverityLevel = "Critical" | "High" | "Medium" | "Low" | "Info";

export interface SeverityCounts {
  Critical: number;
  High: number;
  Medium: number;
  Low: number;
  Info: number;
  total: number;
}

export interface Scan {
  id: string;
  original_filename: string;
  sanitized_filename: string;
  file_size_bytes: number;
  sha256_hash: string;
  package_name: string | null;
  version_name: string | null;
  status: "uploaded" | "queued" | "analyzing" | "completed" | "failed";
  progress_stage: string | null;
  progress_message: string | null;
  analyzer_used: string | null;
  authorization_confirmed: boolean;
  confirmation_text: string;
  error_message: string | null;
  created_at: string;
  started_at: string | null;
  completed_at: string | null;
  severity_counts: SeverityCounts;
}

export interface Finding {
  id: string;
  scan_id: string;
  category: string;
  title: string;
  severity: SeverityLevel;
  cvss_score: number;
  cwe_id: string;
  masvs_id: string;
  file_path: string | null;
  line_number: number | null;
  evidence: string;
  description: string;
  remediation_summary: string;
  remediation_why: string;
  remediation_steps: string[];
  code_example: string | null;
  llm_suggestion: string | null;
  created_at: string;
}

export interface ReportRecord {
  id: string;
  scan_id: string;
  format: "markdown" | "pdf";
  file_size_bytes: number;
  created_at: string;
  preview_markdown: string | null;
}

export interface AuditLogEntry {
  id: string;
  scan_id: string | null;
  action: string;
  filename: string;
  sha256_hash: string;
  user_confirmed: boolean;
  confirmation_statement: string | null;
  details: string | null;
  created_at: string;
}

export interface HealthStatus {
  status: string;
  database: string;
  mobsf_available: boolean;
  llm_remediation_enabled: boolean;
  confirmation_statement: string;
}
