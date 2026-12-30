import type { SeverityLevel } from "../types";

export function SeverityBadge({ severity }: { severity: SeverityLevel | string }) {
  const key = severity.toLowerCase();
  const cls =
    key === "critical"
      ? "badge-critical"
      : key === "high"
      ? "badge-high"
      : key === "medium"
      ? "badge-medium"
      : key === "low"
      ? "badge-low"
      : "badge-info";

  return <span className={`badge ${cls}`}>{severity}</span>;
}
