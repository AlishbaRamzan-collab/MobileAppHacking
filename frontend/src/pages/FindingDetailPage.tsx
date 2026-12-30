import { ArrowLeft, Sparkles, Wrench } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api } from "../api/client";
import { SeverityBadge } from "../components/SeverityBadge";
import type { Finding, HealthStatus } from "../types";

export function FindingDetailPage() {
  const { scanId, findingId } = useParams<{ scanId: string; findingId: string }>();
  const [finding, setFinding] = useState<Finding | null>(null);
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [snippet, setSnippet] = useState("");
  const [llmOutput, setLlmOutput] = useState<string | null>(null);
  const [llmLoading, setLlmLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!findingId) return;
    Promise.all([api.getFinding(findingId), api.getHealth()])
      .then(([f, h]) => {
        setFinding(f);
        setHealth(h);
        setSnippet(f.evidence);
        if (f.llm_suggestion) setLlmOutput(f.llm_suggestion);
      })
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load finding."));
  }, [findingId]);

  const handleLlmSuggest = async () => {
    if (!finding || !snippet.trim()) return;
    setLlmLoading(true);
    try {
      const res = await api.requestLlmRemediation(finding.id, snippet);
      setLlmOutput(res.suggestion);
    } catch (err) {
      setLlmOutput(err instanceof Error ? err.message : "Failed to generate LLM suggestion.");
    } finally {
      setLlmLoading(false);
    }
  };

  if (error) return <div className="alert alert-error">{error}</div>;
  if (!finding) return <div className="card">Loading finding details...</div>;

  const location = finding.file_path
    ? `${finding.file_path}${finding.line_number ? ` (Line ${finding.line_number})` : ""}`
    : "APK Archive";

  return (
    <div className="stack">
      <div className="row">
        <Link className="btn btn-secondary" to={`/scans/${scanId}/findings`}>
          <ArrowLeft size={16} /> Back to Findings Dashboard
        </Link>
      </div>

      <section className="card stack">
        <div className="space-between">
          <h1 style={{ margin: 0, fontSize: "1.3rem" }}>{finding.title}</h1>
          <div className="row">
            <SeverityBadge severity={finding.severity} />
            <span className="badge badge-info">CVSS {finding.cvss_score.toFixed(1)}</span>
          </div>
        </div>

        <div className="grid-cards">
          <div className="stat-card">
            <div className="muted">CWE Identifier</div>
            <div className="mono" style={{ fontWeight: 700, marginTop: 4 }}>{finding.cwe_id}</div>
          </div>
          <div className="stat-card">
            <div className="muted">OWASP MASVS / MASTG</div>
            <div className="mono" style={{ fontWeight: 700, marginTop: 4 }}>{finding.masvs_id}</div>
          </div>
          <div className="stat-card">
            <div className="muted">Location</div>
            <div className="mono" style={{ fontWeight: 700, marginTop: 4 }}>{location}</div>
          </div>
        </div>

        <div>
          <strong>Static Evidence:</strong>
          <pre className="code-block">{finding.evidence}</pre>
        </div>
      </section>

      <section className="card stack">
        <div className="row">
          <Wrench size={20} color="#0f4c81" />
          <h2 style={{ margin: 0, fontSize: "1.15rem" }}>Rule-Based Remediation Advisor</h2>
        </div>

        <div>
          <strong>What the problem is</strong>
          <p style={{ margin: "0.35rem 0 0" }}>{finding.remediation_summary}</p>
        </div>

        <div>
          <strong>Why it matters</strong>
          <p style={{ margin: "0.35rem 0 0" }}>{finding.remediation_why}</p>
        </div>

        <div>
          <strong>Concrete fix steps</strong>
          <ol style={{ margin: "0.4rem 0 0", paddingLeft: "1.25rem" }}>
            {finding.remediation_steps.map((step, idx) => (
              <li key={idx} style={{ marginBottom: "0.35rem" }}>
                {step}
              </li>
            ))}
          </ol>
        </div>

        {finding.code_example && (
          <div>
            <strong>Recommended code / configuration example</strong>
            <pre className="code-block">{finding.code_example}</pre>
          </div>
        )}
      </section>

      <section className="card stack">
        <div className="space-between">
          <div className="row">
            <Sparkles size={18} color="#0284c7" />
            <h2 style={{ margin: 0, fontSize: "1.1rem" }}>Optional AI Patch Suggestion</h2>
          </div>
          <span className="badge badge-info">
            {health?.llm_remediation_enabled ? "Feature Flag Enabled" : "Optional / Disabled"}
          </span>
        </div>

        <p className="muted" style={{ margin: 0 }}>
          {health?.llm_remediation_enabled
            ? "Paste the relevant snippet from your authorized project to generate a contextual patch."
            : "LLM assistance is optional and disabled (no API key required). Rule-based remediation above works 100% offline."}
        </p>

        <textarea
          className="textarea"
          value={snippet}
          onChange={(e) => setSnippet(e.target.value)}
          placeholder="Paste code or manifest snippet..."
        />

        <div className="row">
          <button
            type="button"
            className="btn btn-secondary"
            disabled={llmLoading || !health?.llm_remediation_enabled}
            onClick={() => void handleLlmSuggest()}
          >
            <Sparkles size={15} />
            {llmLoading ? "Generating..." : "Generate Optional LLM Patch"}
          </button>
        </div>

        {llmOutput && <pre className="code-block">{llmOutput}</pre>}
      </section>
    </div>
  );
}
