import {
  CheckCircle2,
  Clock,
  FileDown,
  Loader2,
  ShieldCheck,
  UploadCloud,
  XCircle,
} from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api } from "../api/client";
import type { Scan } from "../types";

export function ScanProgressPage() {
  const { scanId } = useParams<{ scanId: string }>();
  const [scan, setScan] = useState<Scan | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!scanId) return;
    let active = true;
    let timer: number | undefined;

    const poll = async () => {
      try {
        const data = await api.getScan(scanId);
        if (!active) return;
        setScan(data);
        if (data.status === "uploaded" || data.status === "queued" || data.status === "analyzing") {
          timer = window.setTimeout(() => void poll(), 1000);
        }
      } catch (err) {
        if (!active) return;
        setError(err instanceof Error ? err.message : "Unable to load scan status.");
      }
    };

    void poll();
    return () => {
      active = false;
      if (timer) window.clearTimeout(timer);
    };
  }, [scanId]);

  if (error) {
    return (
      <div className="card stack">
        <div className="alert alert-error">{error}</div>
        <Link to="/" className="btn btn-secondary" style={{ width: "fit-content" }}>
          Back to Upload
        </Link>
      </div>
    );
  }

  if (!scan) {
    return (
      <div className="card row" role="status" aria-live="polite">
        <Loader2 size={18} className="spin" /> Loading scan metadata...
      </div>
    );
  }

  const isRunning = scan.status === "queued" || scan.status === "analyzing" || scan.status === "uploaded";
  const isMobSfUpload = scan.progress_stage === "mobsf_uploading";
  const isSourceScan = scan.analyzer_used === "source_static" || scan.progress_stage === "source_analyzing";
  const isFallback =
    scan.analyzer_used === "builtin_fallback" ||
    scan.progress_stage === "fallback_analyzing" ||
    scan.progress_stage === "fallback_supplement";
  const mobSfWasUsed =
    scan.analyzer_used === "mobsf" || scan.progress_stage?.startsWith("mobsf_") === true;

  const mobSfStatus = isSourceScan
    ? "Not needed for source scans"
    : isMobSfUpload
      ? "Uploading APK to MobSF"
      : mobSfWasUsed
        ? "APK received by MobSF"
        : isFallback
          ? "Skipped; using built-in analyzer"
          : "Waiting";

  const progressMessage =
    scan.progress_message ||
    (scan.status === "completed"
      ? "Analysis complete."
      : scan.status === "failed"
        ? "The scan failed."
        : "Waiting for the analysis worker...");

  return (
    <div className="stack">
      <section className="card stack">
        <div className="space-between">
          <div>
            <h1 style={{ margin: 0, fontSize: "1.3rem" }}>Scan Progress</h1>
            <p style={{ margin: "0.25rem 0 0" }}>{scan.sanitized_filename}</p>
            <p className="muted mono" style={{ margin: "0.25rem 0 0" }}>
              SHA-256: {scan.sha256_hash}
            </p>
          </div>
          <span className={`badge ${scan.status === "failed" ? "badge-critical" : "badge-info"}`}>
            {scan.status.toUpperCase()}
          </span>
        </div>

        <div
          className={`scan-status-panel ${scan.status === "failed" ? "scan-status-error" : ""}`}
          role="status"
          aria-live="polite"
        >
          {scan.status === "completed" ? (
            <CheckCircle2 size={22} color="#166534" aria-hidden="true" />
          ) : scan.status === "failed" ? (
            <XCircle size={22} color="#991b1b" aria-hidden="true" />
          ) : (
            <Loader2 size={22} className="spin" aria-hidden="true" />
          )}
          <div>
            <strong>{progressMessage}</strong>
            {isRunning && <p className="muted" style={{ margin: "0.2rem 0 0" }}>This page updates automatically.</p>}
          </div>
        </div>

        {isMobSfUpload && (
          <div
            className="progress-track"
            role="progressbar"
            aria-label="Uploading APK to MobSF"
            aria-valuetext="Upload in progress"
          >
            <div className="progress-indeterminate" />
          </div>
        )}

        <div className="grid-cards">
          <div className="stat-card">
            <div className="muted">1. Authorization &amp; quarantine</div>
            <div className="row" style={{ marginTop: "0.4rem", fontWeight: 600 }}>
              <ShieldCheck size={18} color="#166534" aria-hidden="true" /> Verified
            </div>
          </div>
          <div className="stat-card">
            <div className="muted">2. Transfer to MobSF</div>
            <div className="row" style={{ marginTop: "0.4rem", fontWeight: 600 }}>
              {isMobSfUpload ? (
                <UploadCloud size={18} color="#0f4c81" aria-hidden="true" />
              ) : mobSfWasUsed ? (
                <CheckCircle2 size={18} color="#166534" aria-hidden="true" />
              ) : (
                <Clock size={18} color="#64748b" aria-hidden="true" />
              )}
              {mobSfStatus}
            </div>
          </div>
          <div className="stat-card">
            <div className="muted">3. Static analysis</div>
            <div className="row" style={{ marginTop: "0.4rem", fontWeight: 600 }}>
              {isRunning ? (
                <>
                  <Loader2 size={18} className="spin" aria-hidden="true" />
                  {isFallback ? "Built-in analyzer running" : isSourceScan ? "Source checks running" : "Running"}
                </>
              ) : scan.status === "completed" ? (
                <>
                  <CheckCircle2 size={18} color="#166534" aria-hidden="true" />
                  {scan.analyzer_used || "Completed"}
                </>
              ) : (
                <>
                  <XCircle size={18} color="#991b1b" aria-hidden="true" /> Failed
                </>
              )}
            </div>
          </div>
          <div className="stat-card">
            <div className="muted">4. Findings</div>
            <div className="stat-value">{scan.severity_counts.total}</div>
          </div>
        </div>

        {scan.status === "failed" && scan.error_message && (
          <div className="alert alert-error">{scan.error_message}</div>
        )}

        <div className="row">
          {scan.status === "completed" && (
            <>
              <Link className="btn" to={`/scans/${scan.id}/findings`}>
                Open Findings Dashboard
              </Link>
              <Link className="btn btn-secondary" to={`/scans/${scan.id}/reports`}>
                <FileDown size={16} /> Export PDF / Markdown Report
              </Link>
            </>
          )}
          <Link className="btn btn-secondary" to="/">
            Back to Scans
          </Link>
        </div>
      </section>
    </div>
  );
}
