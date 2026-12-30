import { ArrowRight, FileDown, Search } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api } from "../api/client";
import { SeverityBadge } from "../components/SeverityBadge";
import type { Finding, Scan } from "../types";

const SEVERITIES = ["All", "Critical", "High", "Medium", "Low", "Info"] as const;

export function DashboardPage() {
  const { scanId } = useParams<{ scanId: string }>();
  const [scan, setScan] = useState<Scan | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [severityFilter, setSeverityFilter] = useState<string>("All");
  const [query, setQuery] = useState("");
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!scanId) return;
    Promise.all([api.getScan(scanId), api.listFindings(scanId)])
      .then(([s, f]) => {
        setScan(s);
        setFindings(f);
      })
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load findings."));
  }, [scanId]);

  const filtered = useMemo(() => {
    return findings.filter((item) => {
      if (severityFilter !== "All" && item.severity !== severityFilter) {
        return false;
      }
      if (query.trim()) {
        const q = query.toLowerCase();
        return (
          item.title.toLowerCase().includes(q) ||
          item.cwe_id.toLowerCase().includes(q) ||
          item.masvs_id.toLowerCase().includes(q) ||
          (item.file_path || "").toLowerCase().includes(q) ||
          item.evidence.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [findings, severityFilter, query]);

  if (error) {
    return <div className="alert alert-error">{error}</div>;
  }

  if (!scan) {
    return <div className="card">Loading dashboard...</div>;
  }

  return (
    <div className="stack">
      <div className="card space-between">
        <div>
          <h1 style={{ margin: 0, fontSize: "1.3rem" }}>Findings Dashboard: {scan.sanitized_filename}</h1>
          <div className="muted mono" style={{ marginTop: "0.25rem" }}>
            Package: {scan.package_name || "Unknown"} &middot; Version: {scan.version_name || "N/A"} &middot; Engine:{" "}
            {scan.analyzer_used || "N/A"}
          </div>
        </div>
        <div className="row">
          <Link className="btn" to={`/scans/${scan.id}/reports`}>
            <FileDown size={16} /> Export Report
          </Link>
        </div>
      </div>

      <div className="grid-cards">
        <div className="stat-card">
          <div className="muted">Total Findings</div>
          <div className="stat-value">{scan.severity_counts.total}</div>
        </div>
        <div className="stat-card">
          <div className="muted">Critical</div>
          <div className="stat-value" style={{ color: "#991b1b" }}>{scan.severity_counts.Critical}</div>
        </div>
        <div className="stat-card">
          <div className="muted">High</div>
          <div className="stat-value" style={{ color: "#9a3412" }}>{scan.severity_counts.High}</div>
        </div>
        <div className="stat-card">
          <div className="muted">Medium</div>
          <div className="stat-value" style={{ color: "#854d0e" }}>{scan.severity_counts.Medium}</div>
        </div>
        <div className="stat-card">
          <div className="muted">Low / Info</div>
          <div className="stat-value" style={{ color: "#166534" }}>
            {scan.severity_counts.Low + scan.severity_counts.Info}
          </div>
        </div>
      </div>

      <div className="card stack">
        <div className="space-between">
          <div className="row">
            {SEVERITIES.map((sev) => (
              <button
                key={sev}
                type="button"
                className={`btn ${severityFilter === sev ? "" : "btn-secondary"}`}
                onClick={() => setSeverityFilter(sev)}
              >
                {sev}
              </button>
            ))}
          </div>
          <div className="row" style={{ minWidth: 260 }}>
            <Search size={16} color="#64748b" />
            <input
              className="input"
              placeholder="Filter by title, CWE, MASVS, file..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>
        </div>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Severity</th>
                <th>Vulnerability &amp; Fix Preview</th>
                <th>Location</th>
                <th>CWE / OWASP MASVS</th>
                <th>Evidence</th>
                <th>Detail</th>
              </tr>
            </thead>
            <tbody>
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={6} className="muted">
                    No findings match the current filter.
                  </td>
                </tr>
              ) : (
                filtered.map((f) => {
                  const loc = f.file_path
                    ? `${f.file_path}${f.line_number ? `:${f.line_number}` : ""}`
                    : "APK Archive";
                  return (
                    <tr key={f.id}>
                      <td>
                        <div className="stack" style={{ gap: "0.3rem" }}>
                          <SeverityBadge severity={f.severity} />
                          <span className="muted mono">CVSS {f.cvss_score.toFixed(1)}</span>
                        </div>
                      </td>
                      <td>
                        <div style={{ fontWeight: 600 }}>{f.title}</div>
                        <div className="muted" style={{ marginTop: "0.2rem" }}>
                          {f.remediation_summary}
                        </div>
                      </td>
                      <td className="mono">{loc}</td>
                      <td className="mono">
                        <div>{f.cwe_id}</div>
                        <div className="muted">{f.masvs_id}</div>
                      </td>
                      <td className="mono" style={{ maxWidth: 240, wordBreak: "break-word" }}>
                        {f.evidence}
                      </td>
                      <td>
                        <Link
                          className="btn btn-secondary"
                          to={`/scans/${scan.id}/findings/${f.id}`}
                        >
                          Fix <ArrowRight size={14} />
                        </Link>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
