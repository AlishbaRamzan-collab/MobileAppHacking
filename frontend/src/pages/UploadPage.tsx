import {
  AlertTriangle,
  CheckCircle2,
  Code2,
  Download,
  FileCode2,
  HelpCircle,
  Play,
  Sparkles,
  Trash2,
  UploadCloud,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api } from "../api/client";
import type { HealthStatus, Scan } from "../types";

const DEFAULT_CONFIRMATION =
  "I own this APK or have explicit written permission to test it. This APK is a practice target, not a third-party production app.";

const SAMPLE_MANIFEST = `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.practiceapp">
    <application
        android:allowBackup="true"
        android:debuggable="true"
        android:usesCleartextTraffic="true">
        <activity
            android:name=".InternalAdminActivity"
            android:exported="true" />
    </application>
</manifest>`;

const SAMPLE_KOTLIN = `package com.example.practiceapp

import android.webkit.WebView
import javax.crypto.Cipher

class NetworkAndCrypto {
    val api_key = "PRACTICE_DEMO_TOKEN_1234567890"
    val endpoint = "http://api.practice-demo.local/v1/login"

    fun configureWeb(webView: WebView) {
        webView.settings.setJavaScriptEnabled(true)
    }

    fun weakEncrypt() = Cipher.getInstance("DES")
}`;

type ScanMode = "apk" | "no_apk";

export function UploadPage() {
  const navigate = useNavigate();
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const sourceInputRef = useRef<HTMLInputElement | null>(null);

  const [mode, setMode] = useState<ScanMode>("apk");
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [scans, setScans] = useState<Scan[]>([]);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);

  // No-APK source/manifest inputs
  const [manifestText, setManifestText] = useState("");
  const [codeFilename, setCodeFilename] = useState("MainActivity.kt");
  const [codeText, setCodeText] = useState("");

  const [confirmed, setConfirmed] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadData = async () => {
    try {
      const [h, s] = await Promise.all([api.getHealth(), api.listScans()]);
      setHealth(h);
      setScans(s);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to reach backend API.");
    }
  };

  useEffect(() => {
    void loadData();
  }, []);

  const confirmationText = health?.confirmation_statement || DEFAULT_CONFIRMATION;

  const handleStartAnalysis = async () => {
    setError(null);
    if (!selectedFile) {
      setError("Please select an Android .apk file first.");
      return;
    }
    if (!confirmed) {
      setError("You must confirm authorization before uploading or scanning.");
      return;
    }

    setSubmitting(true);
    try {
      const uploaded = await api.uploadApk(selectedFile, confirmed, confirmationText);
      await api.startScan(uploaded.id);
      navigate(`/scans/${uploaded.id}/progress`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Upload failed.");
    } finally {
      setSubmitting(false);
    }
  };

  const handleStartSourceScan = async () => {
    setError(null);
    if (!confirmed) {
      setError("You must confirm authorization before scanning manifest or source files.");
      return;
    }
    const files: Array<{ filename: string; content: string }> = [];
    if (manifestText.trim()) {
      files.push({ filename: "AndroidManifest.xml", content: manifestText });
    }
    if (codeText.trim()) {
      files.push({
        filename: codeFilename.trim() || "MainActivity.kt",
        content: codeText,
      });
    }
    if (files.length === 0) {
      setError("Paste AndroidManifest.xml and/or Kotlin/Java/Gradle code, or load the sample.");
      return;
    }

    setSubmitting(true);
    try {
      const queued = await api.uploadSource(files, confirmed, confirmationText);
      navigate(`/scans/${queued.id}/progress`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Source scan failed.");
    } finally {
      setSubmitting(false);
    }
  };

  const handleRunPracticeDemo = async () => {
    setError(null);
    if (!confirmed) {
      setError("Please check the mandatory authorization confirmation box first.");
      return;
    }
    setSubmitting(true);
    try {
      const queued = await api.runPracticeDemo(confirmed, confirmationText);
      navigate(`/scans/${queued.id}/progress`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to launch practice demo.");
    } finally {
      setSubmitting(false);
    }
  };

  const handleLocalSourcePick = async (file: File) => {
    const content = await file.text();
    if (file.name.toLowerCase().includes("manifest") && file.name.toLowerCase().endsWith(".xml")) {
      setManifestText(content);
    } else {
      setCodeFilename(file.name);
      setCodeText(content);
    }
  };

  const handleDelete = async (scanId: string) => {
    try {
      await api.deleteScan(scanId);
      setScans((prev) => prev.filter((s) => s.id !== scanId));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete scan.");
    }
  };

  return (
    <div className="stack">
      <div className="alert alert-warning row" style={{ alignItems: "flex-start" }}>
        <AlertTriangle size={20} style={{ flexShrink: 0, marginTop: 2 }} />
        <div>
          <strong>Authorized Academic &amp; Practice Targets Only:</strong> Scan apps you own,
          have written permission to test, or open-source practice APKs (<strong>DIVA</strong>,{" "}
          <strong>InsecureBankv2</strong>, <strong>InjuredAndroid</strong>,{" "}
          <strong>OWASP UnCrackable</strong>). Static analysis only — never executed.{" "}
          <Link to="/ethics">Read Ethics &amp; Scope Policy</Link>.
        </div>
      </div>

      <section className="card stack">
        <div className="space-between">
          <div>
            <h1 style={{ margin: 0, fontSize: "1.35rem" }}>
              Check Your Android App for Vulnerabilities &amp; Fixes
            </h1>
            <p className="muted" style={{ margin: "0.25rem 0 0" }}>
              Find exact file &amp; line locations, CWE / OWASP MASVS mappings, and step-by-step code fixes.
            </p>
          </div>
          {health && (
            <span className="badge badge-info">
              Engine:{" "}
              {health.mobsf_available
                ? "MobSF Primary + Fallback"
                : "Built-in Static Analyzer"}
            </span>
          )}
        </div>

        <div className="row" role="tablist" aria-label="Scan input mode">
          <button
            type="button"
            role="tab"
            aria-selected={mode === "apk"}
            className={`btn ${mode === "apk" ? "" : "btn-secondary"}`}
            onClick={() => {
              setMode("apk");
              setError(null);
            }}
          >
            <UploadCloud size={16} /> Have an APK File? Upload .apk
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === "no_apk"}
            className={`btn ${mode === "no_apk" ? "" : "btn-secondary"}`}
            onClick={() => {
              setMode("no_apk");
              setError(null);
            }}
          >
            <HelpCircle size={16} /> No APK File? Check App Without an APK
          </button>
        </div>

        {mode === "apk" ? (
          <div
            className="dropzone"
            onClick={() => fileInputRef.current?.click()}
            onDragOver={(e) => e.preventDefault()}
            onDrop={(e) => {
              e.preventDefault();
              const file = e.dataTransfer.files?.[0];
              if (file) setSelectedFile(file);
            }}
          >
            <input
              ref={fileInputRef}
              type="file"
              accept=".apk"
              style={{ display: "none" }}
              onChange={(e) => setSelectedFile(e.target.files?.[0] ?? null)}
            />
            <UploadCloud size={34} color="#0f4c81" />
            <div style={{ fontWeight: 600, marginTop: "0.45rem" }}>
              {selectedFile ? (
                <span className="row" style={{ justifyContent: "center" }}>
                  <FileCode2 size={18} />
                  {selectedFile.name} ({(selectedFile.size / 1024).toFixed(1)} KB)
                </span>
              ) : (
                "Click or drag a practice .apk file here"
              )}
            </div>
            <div className="muted" style={{ marginTop: "0.25rem" }}>
              Max 100 MB &middot; Validated &amp; quarantined &middot; Zero execution
            </div>
          </div>
        ) : (
          <div className="stack">
            <div className="alert">
              <strong>3 Ways to Check Your App Without an APK File:</strong>
              <ol style={{ margin: "0.45rem 0 0", paddingLeft: "1.25rem" }}>
                <li>
                  <strong>Scan Manifest / Source Directly Below:</strong> Paste or load your{" "}
                  <span className="mono">AndroidManifest.xml</span>,{" "}
                  <span className="mono">network_security_config.xml</span>,{" "}
                  <span className="mono">build.gradle.kts</span>, or Kotlin/Java file — no compiled APK needed.
                </li>
                <li>
                  <strong>Build a Debug APK in Android Studio:</strong> Open your project and click{" "}
                  <em>Build &rarr; Build Bundle(s) / APK(s) &rarr; Build APK(s)</em> (or run{" "}
                  <span className="mono">./gradlew assembleDebug</span>), then upload{" "}
                  <span className="mono">app/build/outputs/apk/debug/app-debug.apk</span>.
                </li>
                <li>
                  <strong>Pull Your Own Installed App via USB (ADB):</strong> For apps you authored,
                  run <span className="mono">adb shell pm path &lt;your.package.name&gt;</span> and{" "}
                  <span className="mono">adb pull &lt;path&gt;</span>, or test right now with our built-in practice demo.
                </li>
              </ol>
            </div>

            <div className="row">
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => {
                  setManifestText(SAMPLE_MANIFEST);
                  setCodeFilename("NetworkAndCrypto.kt");
                  setCodeText(SAMPLE_KOTLIN);
                }}
              >
                <Sparkles size={15} /> Load Sample Manifest &amp; Kotlin
              </button>
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => sourceInputRef.current?.click()}
              >
                <Code2 size={15} /> Pick Local .xml / .kt / .java / .gradle File
              </button>
              <input
                ref={sourceInputRef}
                type="file"
                accept=".xml,.kt,.java,.gradle,.kts,.properties,.json"
                style={{ display: "none" }}
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  if (f) void handleLocalSourcePick(f);
                }}
              />
              <a
                className="btn btn-secondary"
                href={api.getPracticeDemoDownloadUrl()}
                download="practice_diva_demo.apk"
              >
                <Download size={15} /> Download Sample Practice APK
              </a>
            </div>

            <div className="stack" style={{ gap: "0.75rem" }}>
              <div>
                <label className="muted" style={{ display: "block", marginBottom: 4 }}>
                  <span className="mono">AndroidManifest.xml</span> (optional if scanning code below)
                </label>
                <textarea
                  className="textarea"
                  value={manifestText}
                  onChange={(e) => setManifestText(e.target.value)}
                  placeholder='Paste your AndroidManifest.xml here (e.g. <manifest package="com.example.app">...)'
                />
              </div>

              <div>
                <div className="space-between" style={{ marginBottom: 4 }}>
                  <label className="muted">Kotlin / Java / Gradle / Config File (optional)</label>
                  <input
                    className="input mono"
                    style={{ maxWidth: 260 }}
                    value={codeFilename}
                    onChange={(e) => setCodeFilename(e.target.value)}
                    placeholder="MainActivity.kt"
                  />
                </div>
                <textarea
                  className="textarea"
                  value={codeText}
                  onChange={(e) => setCodeText(e.target.value)}
                  placeholder="Paste MainActivity.kt, build.gradle.kts, network_security_config.xml, or Java source here..."
                />
              </div>
            </div>
          </div>
        )}

        <label className="consent-box">
          <input
            type="checkbox"
            checked={confirmed}
            onChange={(e) => setConfirmed(e.target.checked)}
            style={{ marginTop: 4 }}
          />
          <span>
            <strong>Mandatory Authorization Confirmation:</strong> {confirmationText}
          </span>
        </label>

        {error && <div className="alert alert-error">{error}</div>}

        <div className="row">
          {mode === "apk" ? (
            <button
              type="button"
              className="btn"
              disabled={submitting || !selectedFile || !confirmed}
              onClick={() => void handleStartAnalysis()}
            >
              <Play size={16} />
              {submitting ? "Uploading & Starting Scan..." : "Run Static Security Scan"}
            </button>
          ) : (
            <>
              <button
                type="button"
                className="btn"
                disabled={submitting || !confirmed || (!manifestText.trim() && !codeText.trim())}
                onClick={() => void handleStartSourceScan()}
              >
                <Play size={16} />
                {submitting ? "Analyzing Source..." : "Scan Manifest / Source Code"}
              </button>
              <button
                type="button"
                className="btn btn-secondary"
                disabled={submitting || !confirmed}
                onClick={() => void handleRunPracticeDemo()}
              >
                <Sparkles size={16} />
                Run 1-Click Built-in Practice APK Demo
              </button>
            </>
          )}
        </div>
      </section>

      <section className="card stack">
        <div className="space-between">
          <h2 style={{ margin: 0, fontSize: "1.12rem" }}>Recent Scans</h2>
          <button type="button" className="btn btn-secondary" onClick={() => void loadData()}>
            Refresh
          </button>
        </div>

        {scans.length === 0 ? (
          <p className="muted" style={{ margin: 0 }}>
            No scans yet. Upload a practice APK or use the &ldquo;No APK File?&rdquo; tab above to begin.
          </p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Target</th>
                  <th>Package</th>
                  <th>Status</th>
                  <th>Engine</th>
                  <th>Findings</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {scans.map((scan) => (
                  <tr key={scan.id}>
                    <td>
                      <div style={{ fontWeight: 600 }}>{scan.sanitized_filename}</div>
                      <div className="mono muted">{scan.sha256_hash.slice(0, 16)}...</div>
                    </td>
                    <td className="mono">{scan.package_name || "Pending"}</td>
                    <td>
                      <span className="row" style={{ gap: "0.35rem" }}>
                        {scan.status === "completed" && <CheckCircle2 size={15} color="#166534" />}
                        <strong>{scan.status}</strong>
                      </span>
                    </td>
                    <td className="mono">{scan.analyzer_used || "-"}</td>
                    <td>
                      {scan.status === "completed" ? (
                        <span>
                          {scan.severity_counts.total} total ({scan.severity_counts.Critical}C /{" "}
                          {scan.severity_counts.High}H / {scan.severity_counts.Medium}M)
                        </span>
                      ) : (
                        "-"
                      )}
                    </td>
                    <td>
                      <div className="row">
                        {scan.status === "completed" ? (
                          <>
                            <Link className="btn btn-secondary" to={`/scans/${scan.id}/findings`}>
                              Dashboard
                            </Link>
                            <Link className="btn btn-secondary" to={`/scans/${scan.id}/reports`}>
                              Export
                            </Link>
                          </>
                        ) : (
                          <Link className="btn btn-secondary" to={`/scans/${scan.id}/progress`}>
                            Progress
                          </Link>
                        )}
                        <button
                          type="button"
                          className="btn btn-secondary"
                          title="Delete scan"
                          onClick={() => void handleDelete(scan.id)}
                        >
                          <Trash2 size={15} />
                        </button>
                      </div>
                    </td>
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
