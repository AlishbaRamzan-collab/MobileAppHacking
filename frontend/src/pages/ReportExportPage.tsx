import { ArrowLeft, Download, FileText } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api } from "../api/client";
import type { ReportRecord, Scan } from "../types";

export function ReportExportPage() {
  const { scanId } = useParams<{ scanId: string }>();
  const [scan, setScan] = useState<Scan | null>(null);
  const [reports, setReports] = useState<ReportRecord[]>([]);
  const [previewMd, setPreviewMd] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!scanId) return;
    Promise.all([api.getScan(scanId), api.listReports(scanId)])
      .then(([s, r]) => {
        setScan(s);
        setReports(r);
      })
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load reports."));
  }, [scanId]);

  const handleGenerate = async (format: "markdown" | "pdf") => {
    if (!scanId) return;
    setError(null);
    setBusy(format);
    try {
      const created = await api.generateReport(scanId, format);
      setReports((prev) => [created, ...prev]);
      if (created.preview_markdown) {
        setPreviewMd(created.preview_markdown);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Report generation failed.");
    } finally {
      setBusy(null);
    }
  };

  if (error) return <div className="alert alert-error">{error}</div>;
  if (!scan) return <div className="card">Loading report exporter...</div>;

  return (
    <div className="stack">
      <div className="row">
        <Link className="btn btn-secondary" to={`/scans/${scan.id}/findings`}>
          <ArrowLeft size={16} /> Back to Findings Dashboard
        </Link>
      </div>

      <section className="card stack">
        <h1 style={{ margin: 0, fontSize: "1.3rem" }}>Export Security Assessment Report</h1>
        <p className="muted" style={{ margin: 0 }}>
          Target: <span className="mono">{scan.sanitized_filename}</span> &middot; Findings:{" "}
          {scan.severity_counts.total} &middot; Includes findings table, CWE/MASVS mappings, evidence, and remediation advice.
        </p>

        <div className="row">
          <button
            type="button"
            className="btn"
            disabled={busy !== null}
            onClick={() => void handleGenerate("markdown")}
          >
            <FileText size={16} />
            {busy === "markdown" ? "Generating Markdown..." : "Generate Markdown Report (.md)"}
          </button>
          <button
            type="button"
            className="btn btn-secondary"
            disabled={busy !== null}
            onClick={() => void handleGenerate("pdf")}
          >
            <Download size={16} />
            {busy === "pdf" ? "Generating PDF..." : "Generate PDF Report (.pdf)"}
          </button>
        </div>
      </section>

      <section className="card stack">
        <h2 style={{ margin: 0, fontSize: "1.1rem" }}>Generated Reports</h2>
        {reports.length === 0 ? (
          <p className="muted" style={{ margin: 0 }}>
            No reports generated for this scan yet. Choose Markdown or PDF above.
          </p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Format</th>
                  <th>Size</th>
                  <th>Created</th>
                  <th>Download</th>
                </tr>
              </thead>
              <tbody>
                {reports.map((rep) => (
                  <tr key={rep.id}>
                    <td className="mono">{rep.format.toUpperCase()}</td>
                    <td>{(rep.file_size_bytes / 1024).toFixed(1)} KB</td>
                    <td>{new Date(rep.created_at).toLocaleString()}</td>
                    <td>
                      <a
                        className="btn btn-secondary"
                        href={api.getReportDownloadUrl(scan.id, rep.id)}
                        download
                      >
                        <Download size={15} /> Download
                      </a>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {previewMd && (
        <section className="card stack">
          <h2 style={{ margin: 0, fontSize: "1.1rem" }}>Markdown Report Preview</h2>
          <pre className="code-block">{previewMd}</pre>
        </section>
      )}
    </div>
  );
}
