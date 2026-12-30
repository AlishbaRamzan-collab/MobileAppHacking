import { Scale, ShieldAlert } from "lucide-react";
import { useEffect, useState } from "react";
import { api } from "../api/client";
import type { AuditLogEntry } from "../types";

export function EthicsPage() {
  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .listAuditLogs()
      .then(setLogs)
      .catch((err) => {
        setError(err instanceof Error ? err.message : "Unable to load audit events.");
      });
  }, []);

  return (
    <div className="stack">
      <section className="card stack">
        <div className="row">
          <Scale size={22} color="#0f4c81" />
          <h1 style={{ margin: 0, fontSize: "1.35rem" }}>Ethics, Legal Scope &amp; Authorized Testing</h1>
        </div>

        <div className="alert alert-warning row" style={{ alignItems: "flex-start" }}>
          <ShieldAlert size={20} style={{ flexShrink: 0, marginTop: 2 }} />
          <div>
            <strong>Unauthorized security testing is illegal in most jurisdictions.</strong> Never
            upload, reverse engineer, or test third-party production APKs without explicit written
            permission from the application owner.
          </div>
        </div>

        <div className="stack" style={{ gap: "0.65rem" }}>
          <h2 style={{ margin: 0, fontSize: "1.05rem" }}>Permitted Academic Practice Targets</h2>
          <ul style={{ margin: 0, paddingLeft: "1.25rem" }}>
            <li><strong>DIVA</strong> (Damn Insecure and Vulnerable App)</li>
            <li><strong>OWASP UnCrackable</strong> (MSTG Hacking Playground)</li>
            <li><strong>InsecureBankv2</strong></li>
            <li><strong>InjuredAndroid</strong></li>
            <li>APKs you authored yourself for coursework or own with written authorization</li>
          </ul>
        </div>

        <div className="stack" style={{ gap: "0.65rem" }}>
          <h2 style={{ margin: 0, fontSize: "1.05rem" }}>Built-in Technical Safeguards</h2>
          <ul style={{ margin: 0, paddingLeft: "1.25rem" }}>
            <li>Mandatory pre-scan authorization checkbox enforced by the FastAPI backend.</li>
            <li>Static analysis only — uploaded APKs are quarantined and never executed or installed.</li>
            <li>No automated Play Store downloaders, no dynamic Frida hooking, and no live verification of extracted tokens.</li>
            <li>All scan &amp; export events are logged in the immutable audit table below.</li>
          </ul>
        </div>
      </section>

      <section className="card stack">
        <h2 style={{ margin: 0, fontSize: "1.12rem" }}>Authorization &amp; Scan Audit Log</h2>
        {error && <div className="alert alert-error">{error}</div>}
        {logs.length === 0 ? (
          <p className="muted" style={{ margin: 0 }}>
            No audit events recorded yet.
          </p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Action</th>
                  <th>Filename</th>
                  <th>SHA-256</th>
                  <th>Confirmed</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {logs.map((entry) => (
                  <tr key={entry.id}>
                    <td>{new Date(entry.created_at).toLocaleString()}</td>
                    <td className="mono">{entry.action}</td>
                    <td className="mono">{entry.filename}</td>
                    <td className="mono">{entry.sha256_hash.slice(0, 14)}...</td>
                    <td>{entry.user_confirmed ? "Yes" : "No"}</td>
                    <td>{entry.details || "-"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
