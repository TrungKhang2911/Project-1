import type { Severity } from "./riskMap";

export const UNIFIED_SEVERITY_COLORS: Record<Severity, string> = {
  Low: "#16a34a",
  Medium: "#d97706",
  High: "#ea580c",
  Critical: "#dc2626",
};

export const UNIFIED_SEVERITY_BG: Record<Severity, string> = {
  Low: "var(--sev-low-bg)",
  Medium: "var(--sev-med-bg)",
  High: "var(--sev-high-bg)",
  Critical: "var(--sev-crit-bg)",
};
