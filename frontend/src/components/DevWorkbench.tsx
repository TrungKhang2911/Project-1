import { useState } from "react";

import {
  formatScore,
  localizePatternInfo,
  PATTERN_DISPLAY_INFO,
  TECHNICAL_CONTROLS,
  type ReportedRisk,
} from "../agentic/riskMap";
import { UNIFIED_SEVERITY_COLORS } from "../agentic/severityPalette";
import { useAssessment } from "../context/AssessmentContext";
import type {
  AgenticPattern,
  AssessmentResponse,
  Resource,
  SensitiveData,
} from "../types";
import { CustomBlueprintStudio } from "./CustomBlueprintStudio";
import { RiskDashboard } from "./RiskDashboard";

const PRIMARY_PATTERNS: Array<Exclude<AgenticPattern, "HUMAN_IN_THE_LOOP">> = [
  "SINGLE_AGENT",
  "REACT",
  "SEQUENTIAL",
  "PARALLEL",
  "COORDINATOR",
  "HIERARCHICAL",
  "SWARM",
];

function buildMatrixFromRisks(risks: ReportedRisk[]): number[][] {
  const matrix = Array.from({ length: 5 }, () => [0, 0, 0, 0, 0]);
  for (const risk of risks) {
    matrix[risk.likelihood - 1][risk.impact - 1] += 1;
  }
  return matrix;
}

function downloadTextFile(filename: string, content: string, mime: string): void {
  const blob = new Blob([content], { type: `${mime};charset=utf-8` });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export function DevWorkbench(): JSX.Element {
  const {
    preferences,
    activeNav,
    setActiveNav,
    systemName,
    setSystemName,
    archNotes,
    setArchNotes,
    primaryPattern,
    setPrimaryPattern,
    secondaryPatterns,
    setSecondaryPatterns,
    oversight,
    setOversight,
    audience,
    setAudience,
    resources,
    setResources,
    sensitiveData,
    setSensitiveData,
    activeControls,
    setActiveControls,
    customBlueprints,
    activeBlueprintIds,
    setActiveBlueprintIds,
    report: academicReport,
    matrixCellFilter,
    setMatrixCellFilter,
  } = useAssessment();

  const language = preferences.language;
  const isEn = language === "en";

  const [configSubTab, setConfigSubTab] = useState<"blocks" | "env" | "controls">("blocks");
  const [controlSearch, setControlSearch] = useState("");
  const [traceFilter, setTraceFilter] = useState("");
  const [hoveredFilter, setHoveredFilter] = useState<
    | { kind: "source"; token: string }
    | { kind: "control"; controlId: string; protectedKinds?: string[] }
    | null
  >(null);

  const builtInControls = Object.values(TECHNICAL_CONTROLS);
  const customPatternBlocks = customBlueprints.filter((b) => b.category !== "control");
  const customControlBlocks = customBlueprints.filter((b) => b.category === "control");
  const totalControlsCount = builtInControls.length + customControlBlocks.length;

  const totalSelectedWeight = activeControls.reduce((sum, id) => {
    const builtInW = TECHNICAL_CONTROLS[id]?.weight;
    if (builtInW !== undefined) return sum + builtInW;
    const customCtrl = customControlBlocks.find((c) => c.code === id);
    return sum + (customCtrl?.discount_weight ?? 0);
  }, 0);
  const cappedSelectedWeight = Math.min(0.8, totalSelectedWeight);
  const controlCoveragePct =
    totalControlsCount > 0
      ? Math.round((activeControls.length / totalControlsCount) * 100)
      : 0;

  function toggleArrayItem<T extends string>(
    list: T[],
    value: T,
    setter: (next: T[]) => void,
  ): void {
    setter(list.includes(value) ? list.filter((item) => item !== value) : [...list, value]);
  }

  /* ========================================================================
     VIEW: CUSTOM BLUEPRINTS STUDIO
     ======================================================================== */
  if (activeNav === "blueprints") {
    return <CustomBlueprintStudio />;
  }

  const derivedOwaspStandards = [
    ...new Set(academicReport.risks.flatMap((r) => r.technical.owasp)),
  ];
  const derivedNistSubcategories = [
    ...new Set(academicReport.risks.flatMap((r) => r.technical.nist)),
  ];
  const aiRiskCount = academicReport.risks.filter((r) => r.id.startsWith("AI-")).length;

  const dashboardAssessment: AssessmentResponse = {
    results: academicReport.risks.map((r) => ({
      source_component: r.technical.triggeredBy.join(", "),
      risk_id: r.id,
      risk_name: isEn ? r.technical.name : `${r.title} (${r.technical.name})`,
      nist_categories: r.technical.nist,
      attack_scenario: `${r.explanation} [OWASP: ${r.technical.owasp.join(", ")}]`,
      inherent_score: r.technical.baseScore,
      residual_likelihood: r.likelihood,
      residual_impact: r.impact,
      residual_score: r.score,
      severity_level: r.severity,
      recommended_action: r.recommendations[0] ?? "",
      missing_mitigations: r.technical.missingControlIds.map(
        (cid) =>
          `[${cid}] ${TECHNICAL_CONTROLS[cid]?.name ?? cid} (-${((TECHNICAL_CONTROLS[cid]?.weight ?? 0) * 100).toFixed(0)}%)`,
      ),
    })),
    overall_risk_score: academicReport.overallScore,
    overall_severity: academicReport.overallSeverity,
    risk_matrix_summary: buildMatrixFromRisks(academicReport.risks),
  };

  /* Data Sensitivity Tier helper for clean 3-level Environment choice */
  const dataTier: "none" | "pii" | "critical" =
    sensitiveData.includes("financial") || sensitiveData.includes("confidential")
      ? "critical"
      : sensitiveData.includes("personal")
        ? "pii"
        : "none";

  function selectDataTier(tier: "none" | "pii" | "critical"): void {
    if (tier === "none") setSensitiveData([]);
    else if (tier === "pii") setSensitiveData(["personal"]);
    else setSensitiveData(["personal", "financial", "confidential"] as SensitiveData[]);
  }

  /* ========================================================================
     VIEW: CONFIG + INTERACTIVE SCORE LEDGER
     ======================================================================== */
  if (activeNav === "config") {
    const filteredBuiltInControls = builtInControls.filter((c) => {
      if (!controlSearch.trim()) return true;
      const q = controlSearch.toLowerCase();
      return (
        c.id.toLowerCase().includes(q) ||
        c.name.toLowerCase().includes(q) ||
        c.description.toLowerCase().includes(q) ||
        c.descriptionEn.toLowerCase().includes(q)
      );
    });

    const filteredCustomControls = customControlBlocks.filter((c) => {
      if (!controlSearch.trim()) return true;
      const q = controlSearch.toLowerCase();
      return (
        c.code.toLowerCase().includes(q) ||
        c.name.toLowerCase().includes(q) ||
        c.description.toLowerCase().includes(q)
      );
    });

    const env = academicReport.environment;

    return (
      <div className="wb-stack">
        {/* Top Sub-Tabs + Quick "+ Define New Structure" Action */}
        <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: "0.75rem" }}>
          <div className="wb-seg-tabs" role="tablist">
            <button
              type="button"
              role="tab"
              aria-selected={configSubTab === "blocks"}
              className={`wb-seg-tab${configSubTab === "blocks" ? " wb-seg-tab--active" : ""}`}
              onClick={() => setConfigSubTab("blocks")}
            >
              A · {isEn ? "Architecture Blocks (R₀)" : "Khối Kiến trúc (Điểm gốc R₀)"}
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={configSubTab === "env"}
              className={`wb-seg-tab${configSubTab === "env" ? " wb-seg-tab--active" : ""}`}
              onClick={() => setConfigSubTab("env")}
            >
              B · {isEn ? "Environment (ΔL, ΔI)" : "Môi trường"} (
              ΔL={env.deltaL >= 0 ? `+${env.deltaL}` : env.deltaL}, ΔI=+{env.deltaI})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={configSubTab === "controls"}
              className={`wb-seg-tab${configSubTab === "controls" ? " wb-seg-tab--active" : ""}`}
              onClick={() => setConfigSubTab("controls")}
            >
              C · {isEn ? "Security Controls (-W%)" : "Kiểm soát Bảo mật"} ({activeControls.length}/
              {totalControlsCount})
            </button>
          </div>

          <button
            type="button"
            className="button-secondary"
            onClick={() => setActiveNav("blueprints")}
          >
            🧩 + {isEn ? "Define New Custom Structure" : "Định nghĩa cấu trúc mới"}
          </button>
        </div>

        {/* TAB A: ARCHITECTURE BLOCKS */}
        {configSubTab === "blocks" && (
          <section className="wb-card">
            <div className="dev-form__two-col">
              <label>
                <span>{isEn ? "System Name" : "Tên hệ thống"}</span>
                <input
                  type="text"
                  className="wizard__text-input"
                  value={systemName}
                  onChange={(e) => setSystemName(e.target.value)}
                  required
                />
              </label>

              <label>
                <span>{isEn ? "Primary Agent Pattern" : "Mẫu điều phối chính"}</span>
                <select
                  value={primaryPattern}
                  onChange={(e) =>
                    setPrimaryPattern(
                      e.target.value as Exclude<AgenticPattern, "HUMAN_IN_THE_LOOP">,
                    )
                  }
                >
                  {PRIMARY_PATTERNS.map((pat) => (
                    <option key={pat} value={pat}>
                      {pat} — {PATTERN_DISPLAY_INFO[pat].googleCloudName}
                    </option>
                  ))}
                </select>
              </label>
            </div>

            <label>
              <span>
                {isEn
                  ? "System Notes (Optional context for AI)"
                  : "Mô tả ngắn hệ thống (Tùy chọn cho phân tích AI)"}
              </span>
              <input
                type="text"
                className="wizard__text-input"
                value={archNotes}
                onChange={(e) => setArchNotes(e.target.value)}
              />
            </label>

            <div>
              <div style={{ fontWeight: 600, fontSize: "0.84rem", marginBottom: "0.45rem", color: "var(--text-secondary)" }}>
                {isEn
                  ? "Composite Agent Patterns (Hover to highlight rows below · Click to toggle)"
                  : "Mẫu Agent kết hợp (Di chuột để soi dòng trong bảng điểm · Nhấp để bật/tắt)"}
              </div>
              <div className="wb-chip-grid">
                {(
                  [
                    "REACT",
                    "SEQUENTIAL",
                    "PARALLEL",
                    "COORDINATOR",
                    "HIERARCHICAL",
                    "SWARM",
                  ] as AgenticPattern[]
                ).map((pat) => {
                  const info = localizePatternInfo(PATTERN_DISPLAY_INFO[pat], language);
                  const isPrimary = primaryPattern === pat;
                  const active = isPrimary || secondaryPatterns.includes(pat);
                  return (
                    <button
                      key={pat}
                      type="button"
                      className={`wb-pattern-chip${active ? " wb-pattern-chip--active" : ""}`}
                      disabled={isPrimary}
                      onMouseEnter={() => setHoveredFilter({ kind: "source", token: pat })}
                      onMouseLeave={() => setHoveredFilter(null)}
                      onClick={() =>
                        toggleArrayItem(secondaryPatterns, pat, setSecondaryPatterns)
                      }
                    >
                      <span>{active ? "✓" : "+"}</span>
                      <code>{pat}</code>
                      <span>{info.friendlyName}</span>
                    </button>
                  );
                })}
              </div>
            </div>

            <div>
              <div style={{ fontWeight: 600, fontSize: "0.84rem", marginBottom: "0.45rem", color: "var(--text-secondary)" }}>
                {isEn ? "Connected Resources & Components" : "Thành phần Dữ liệu & Công cụ kết nối"}
              </div>
              <div className="wb-chip-grid">
                {(
                  [
                    ["internal_docs", isEn ? "RAG / Vector DB" : "Kho tài liệu RAG / Vector DB"],
                    ["web_search", isEn ? "Live Web Search" : "Truy vấn Internet"],
                    ["external_tools", isEn ? "External Tools / MCP" : "Công cụ / API ngoài (MCP)"],
                    ["company_data", isEn ? "Enterprise SQL DB" : "CSDL nghiệp vụ (Đọc/Ghi)"],
                  ] as Array<[Resource, string]>
                ).map(([val, label]) => {
                  const active = resources.includes(val);
                  return (
                    <button
                      key={val}
                      type="button"
                      className={`wb-pattern-chip${active ? " wb-pattern-chip--active" : ""}`}
                      onMouseEnter={() => setHoveredFilter({ kind: "source", token: `res:${val}` })}
                      onMouseLeave={() => setHoveredFilter(null)}
                      onClick={() => toggleArrayItem(resources, val, setResources)}
                    >
                      <span>{active ? "✓" : "+"}</span>
                      <code>{val}</code>
                      <span>{label}</span>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* User-Defined Custom Pattern & Component Chips */}
            <div>
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: "0.45rem" }}>
                <span style={{ fontWeight: 600, fontSize: "0.84rem", color: "var(--text-secondary)" }}>
                  {isEn
                    ? `Custom User-Defined Blocks (${customPatternBlocks.length})`
                    : `Khối Cấu trúc Tự định nghĩa (${customPatternBlocks.length})`}
                </span>
              </div>
              <div className="wb-chip-grid">
                {customPatternBlocks.map((bp) => {
                  const active = activeBlueprintIds.includes(bp.blueprint_id);
                  return (
                    <button
                      key={bp.blueprint_id}
                      type="button"
                      className={`wb-pattern-chip wb-custom-chip${active ? " wb-pattern-chip--active" : ""}`}
                      onMouseEnter={() =>
                        setHoveredFilter({ kind: "source", token: `✦ ${bp.code}` })
                      }
                      onMouseLeave={() => setHoveredFilter(null)}
                      onClick={() =>
                        toggleArrayItem(
                          activeBlueprintIds,
                          bp.blueprint_id,
                          setActiveBlueprintIds,
                        )
                      }
                    >
                      <span>{active ? "✓" : "+"}</span>
                      <code>✦ {bp.code}</code>
                      <span>{bp.name}</span>
                    </button>
                  );
                })}
                <button
                  type="button"
                  className="wb-pattern-chip wb-custom-chip"
                  onClick={() => setActiveNav("blueprints")}
                >
                  <span>+</span>
                  <span>
                    {isEn ? "New Custom Block..." : "Thêm khối mới..."}
                  </span>
                </button>
              </div>
            </div>
          </section>
        )}

        {/* TAB B: ORTHOGONAL 3-FACTOR ENVIRONMENT MODIFIERS */}
        {configSubTab === "env" && (
          <section className="wb-card">
            <div className="wb-card__header">
              <div>
                <h2 className="wb-card__title">
                  {isEn
                    ? "Uniform Environment Shifts (Applied cleanly to all risks)"
                    : "Hệ số Môi trường Đồng nhất (Cộng thẳng, không chồng chéo)"}
                </h2>
                <p className="wb-card__sub">
                  <code>
                    L_ctx = clamp(L₀ + ({env.deltaL >= 0 ? `+${env.deltaL}` : env.deltaL}), 1, 5) · I_ctx = clamp(I₀ + (+{env.deltaI}), 1, 5)
                  </code>
                </p>
              </div>
            </div>

            <div className="wb-env-grid">
              {/* 1. Exposure */}
              <div className="wb-env-box">
                <span className="wb-env-box__title">
                  1 · {isEn ? "Network Exposure (Shifts L)" : "Phạm vi truy cập (Tác động L)"}
                </span>
                <div className="wb-env-options">
                  <button
                    type="button"
                    className={`wb-env-opt${audience === "internal" ? " wb-env-opt--active" : ""}`}
                    onClick={() => setAudience("internal")}
                  >
                    <span>{isEn ? "Internal Authenticated" : "Mạng nội bộ xác thực"}</span>
                    <code>ΔL = 0</code>
                  </button>
                  <button
                    type="button"
                    className={`wb-env-opt${audience === "public" ? " wb-env-opt--active" : ""}`}
                    onClick={() => setAudience("public")}
                  >
                    <span>{isEn ? "Public / External Users" : "Mở công khai bên ngoài"}</span>
                    <code>ΔL = +1</code>
                  </button>
                </div>
              </div>

              {/* 2. Autonomy / HITL */}
              <div className="wb-env-box">
                <span className="wb-env-box__title">
                  2 · {isEn ? "Human Oversight / HITL (Shifts L)" : "Mức tự chủ / HITL (Tác động L)"}
                </span>
                <div className="wb-env-options">
                  <button
                    type="button"
                    className={`wb-env-opt${oversight === "full" ? " wb-env-opt--active" : ""}`}
                    onClick={() => setOversight("full")}
                  >
                    <span>{isEn ? "Mandatory Full Approval" : "Duyệt thủ công mọi tác vụ"}</span>
                    <code>ΔL = -1</code>
                  </button>
                  <button
                    type="button"
                    className={`wb-env-opt${oversight === "partial" ? " wb-env-opt--active" : ""}`}
                    onClick={() => setOversight("partial")}
                  >
                    <span>{isEn ? "Critical Actions Only" : "Chỉ duyệt tác vụ quan trọng"}</span>
                    <code>ΔL = 0</code>
                  </button>
                  <button
                    type="button"
                    className={`wb-env-opt${oversight === "none" ? " wb-env-opt--active" : ""}`}
                    onClick={() => setOversight("none")}
                  >
                    <span>{isEn ? "Fully Autonomous" : "Tự động hoàn toàn"}</span>
                    <code>ΔL = +1</code>
                  </button>
                </div>
              </div>

              {/* 3. Data Sensitivity */}
              <div className="wb-env-box">
                <span className="wb-env-box__title">
                  3 · {isEn ? "Data Sensitivity (Shifts I)" : "Độ nhạy cảm dữ liệu (Tác động I)"}
                </span>
                <div className="wb-env-options">
                  <button
                    type="button"
                    className={`wb-env-opt${dataTier === "none" ? " wb-env-opt--active" : ""}`}
                    onClick={() => selectDataTier("none")}
                  >
                    <span>{isEn ? "Standard / Public Data" : "Dữ liệu thông thường"}</span>
                    <code>ΔI = 0</code>
                  </button>
                  <button
                    type="button"
                    className={`wb-env-opt${dataTier === "pii" ? " wb-env-opt--active" : ""}`}
                    onClick={() => selectDataTier("pii")}
                  >
                    <span>{isEn ? "Personal / PII Records" : "Dữ liệu cá nhân (PII)"}</span>
                    <code>ΔI = +1</code>
                  </button>
                  <button
                    type="button"
                    className={`wb-env-opt${dataTier === "critical" ? " wb-env-opt--active" : ""}`}
                    onClick={() => selectDataTier("critical")}
                  >
                    <span>{isEn ? "Financial / Confidential IP" : "Tài chính / Bí mật trọng yếu"}</span>
                    <code>ΔI = +2</code>
                  </button>
                </div>
              </div>
            </div>
          </section>
        )}

        {/* TAB C: BUILT-IN + CUSTOM SECURITY CONTROLS */}
        {configSubTab === "controls" && (
          <section className="wb-card">
            <div className="wb-card__header">
              <div>
                <h2 className="wb-card__title">
                  {isEn ? "Security Controls (-W% Discount)" : "Kiểm soát Bảo mật (Giảm trực tiếp -W%)"}
                </h2>
                <p className="wb-card__sub">
                  <code>R_final = max(1.0, round(R_ctx × (1 - min(0.80, Σw)), 1))</code>
                </p>
              </div>
              <div style={{ display: "flex", gap: "0.45rem", flexWrap: "wrap" }}>
                <input
                  type="search"
                  className="wb-search-input"
                  placeholder={isEn ? "Search controls..." : "Tìm mã hoặc tên kiểm soát..."}
                  value={controlSearch}
                  onChange={(e) => setControlSearch(e.target.value)}
                />
                <button
                  type="button"
                  className="button-secondary"
                  onClick={() =>
                    setActiveControls([
                      ...builtInControls.map((c) => c.id),
                      ...customControlBlocks.map((c) => c.code),
                    ])
                  }
                >
                  {isEn ? "Enable All" : "Bật tất cả"}
                </button>
                <button
                  type="button"
                  className="button-secondary"
                  onClick={() => setActiveControls([])}
                >
                  {isEn ? "Clear" : "Bỏ chọn"}
                </button>
              </div>
            </div>

            <div className="wb-discount-meter">
              <div className="wb-discount-meter__top">
                <span>
                  {isEn ? "Selected Mitigation Capacity (Σw)" : "Tổng trọng số kiểm soát đang bật (Σw)"}
                </span>
                <span>
                  {Math.round(cappedSelectedWeight * 100)}% / 80% max
                </span>
              </div>
              <div className="wb-discount-meter__track">
                <div
                  className="wb-discount-meter__fill"
                  style={{ width: `${Math.min(100, (cappedSelectedWeight / 0.8) * 100)}%` }}
                />
              </div>
            </div>

            <div className="dev-controls-grid">
              {filteredCustomControls.map((cc) => {
                const checked = activeControls.includes(cc.code);
                return (
                  <label
                    key={cc.blueprint_id}
                    className={`dev-control-card wb-custom-chip${checked ? " dev-control-card--active" : ""}`}
                    onMouseEnter={() =>
                      setHoveredFilter({
                        kind: "control",
                        controlId: cc.code,
                        protectedKinds: cc.protected_kinds,
                      })
                    }
                    onMouseLeave={() => setHoveredFilter(null)}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() =>
                        toggleArrayItem(activeControls, cc.code, setActiveControls)
                      }
                    />
                    <div>
                      <div className="dev-control-card__top">
                        <code>✦ {cc.code}</code>
                        <span className="pattern-pill">
                          -{Math.round(cc.discount_weight * 100)}%
                        </span>
                      </div>
                      <strong>{cc.name}</strong>
                      <small>{cc.description}</small>
                    </div>
                  </label>
                );
              })}

              {filteredBuiltInControls.map((ctrl) => {
                const checked = activeControls.includes(ctrl.id);
                return (
                  <label
                    key={ctrl.id}
                    className={`dev-control-card${checked ? " dev-control-card--active" : ""}`}
                    onMouseEnter={() =>
                      setHoveredFilter({ kind: "control", controlId: ctrl.id })
                    }
                    onMouseLeave={() => setHoveredFilter(null)}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() =>
                        toggleArrayItem(activeControls, ctrl.id, setActiveControls)
                      }
                    />
                    <div>
                      <div className="dev-control-card__top">
                        <code>{ctrl.id}</code>
                        <span className="pattern-pill">
                          -{(ctrl.weight * 100).toFixed(0)}%
                        </span>
                      </div>
                      <strong>{ctrl.name}</strong>
                      <small>{isEn ? ctrl.descriptionEn : ctrl.description}</small>
                    </div>
                  </label>
                );
              })}
            </div>
          </section>
        )}

        {/* ALWAYS-VISIBLE INTERACTIVE SCORE LEDGER TABLE */}
        <section className="wb-card" aria-live="polite">
          <div className="wb-card__header">
            <div>
              <h2 className="wb-card__title">
                {isEn
                  ? "Live Score Ledger (Cause → Effect Breakdown)"
                  : "Bảng Đối chiếu Điểm Trực tiếp (Nhìn rõ tác động A → B → C)"}
              </h2>
              <p className="wb-card__sub">
                {isEn
                  ? "Every selection above updates its exact column in real time."
                  : "Mọi lựa chọn ở A, B, C đều cập nhật tức thì vào đúng cột tương ứng bên dưới."}
              </p>
            </div>

            <div style={{ display: "flex", alignItems: "center", gap: "0.55rem", flexWrap: "wrap" }}>
              <span
                className="wb-live-pill__score"
                style={{
                  backgroundColor: UNIFIED_SEVERITY_COLORS[academicReport.overallSeverity],
                  padding: "0.28rem 0.7rem",
                  fontSize: "0.8rem",
                }}
              >
                Max: {formatScore(academicReport.overallScore)}/25 ({academicReport.overallSeverityLabel})
              </span>
              <span className="wb-live-pill" style={{ padding: "0.26rem 0.7rem" }}>
                {isEn ? "Mean Risk:" : "Điểm TB:"}{" "}
                <strong>{formatScore(academicReport.meanScore)}/25</strong>
              </span>
            </div>
          </div>

          <div className="wb-ledger-wrap">
            <table className="wb-ledger-table">
              <thead>
                <tr>
                  <th scope="col">{isEn ? "Risk Vector" : "Rủi ro phát sinh"}</th>
                  <th scope="col">{isEn ? "Source (Part A)" : "Nguồn (Phần A)"}</th>
                  <th scope="col">{isEn ? "Base (R₀)" : "Gốc (R₀)"}</th>
                  <th scope="col">{isEn ? "Environment (Part B)" : "Môi trường (Phần B)"}</th>
                  <th scope="col">{isEn ? "Controls (Part C)" : "Kiểm soát (Phần C)"}</th>
                  <th scope="col">{isEn ? "Final Score" : "Điểm cuối"}</th>
                </tr>
              </thead>
              <tbody>
                {academicReport.risks.map((r) => {
                  const matchesHover =
                    hoveredFilter === null
                      ? null
                      : hoveredFilter.kind === "source"
                        ? r.technical.triggeredBy.some((t) => t === hoveredFilter.token)
                        : r.technical.mitigationControlIds.includes(hoveredFilter.controlId) ||
                          r.technical.appliedControlIds.includes(hoveredFilter.controlId) ||
                          Boolean(
                            hoveredFilter.protectedKinds &&
                              (hoveredFilter.protectedKinds.length === 0 ||
                                hoveredFilter.protectedKinds.includes(r.technical.kind)),
                          );

                  const rowClass =
                    matchesHover === null
                      ? ""
                      : matchesHover
                        ? "wb-ledger-row--highlight"
                        : "wb-ledger-row--dim";

                  const dL = r.technical.envDeltaL;
                  const dI = r.technical.envDeltaI;
                  const shiftText = `${dL >= 0 ? `+${dL}` : dL}L, +${dI}I`;
                  const wPct = Math.round(r.technical.discountWeight * 100);

                  return (
                    <tr key={r.id} className={rowClass}>
                      <td>
                        <div style={{ display: "flex", alignItems: "center", gap: "0.35rem", flexWrap: "wrap" }}>
                          <code>{r.id}</code>
                          {r.isCustomBlueprint && (
                            <span className="source-badge source-badge--ai">
                              ✦ {isEn ? "Custom" : "Tự tạo"}
                            </span>
                          )}
                          {r.id.startsWith("AI-") && (
                            <span className="source-badge source-badge--ai">✦ AI</span>
                          )}
                        </div>
                        <strong style={{ color: "var(--text-primary)" }}>{r.title}</strong>
                      </td>

                      <td>
                        <div style={{ display: "flex", flexWrap: "wrap", gap: "0.25rem" }}>
                          {r.technical.triggeredBy.map((src) => (
                            <span key={src} className="std-tag" style={{ margin: 0 }}>
                              {src}
                            </span>
                          ))}
                        </div>
                      </td>

                      <td className="wb-ledger-mono">
                        {r.technical.baseLikelihood}×{r.technical.baseImpact} ={" "}
                        <strong>{r.technical.baseScore}</strong>
                      </td>

                      <td className="wb-ledger-mono">
                        <span style={{ color: "var(--text-muted)" }}>({shiftText})</span> →{" "}
                        {r.technical.contextLikelihood}×{r.technical.contextImpact} ={" "}
                        <strong>{r.technical.contextScore}</strong>
                      </td>

                      <td className="wb-ledger-mono">
                        {wPct > 0 ? (
                          <span style={{ color: "var(--sev-low)" }}>
                            -{wPct}% ({r.technical.appliedControlIds.length}{" "}
                            {isEn ? "ctrl" : "KS"})
                          </span>
                        ) : (
                          <span style={{ color: "var(--text-muted)" }}>0%</span>
                        )}
                      </td>

                      <td className="wb-ledger-mono">
                        <span
                          className="wb-live-pill__score"
                          style={{
                            backgroundColor: UNIFIED_SEVERITY_COLORS[r.severity],
                            fontSize: "0.78rem",
                          }}
                        >
                          {formatScore(r.score)} / 25 · {r.severity}
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    );
  }

  /* ========================================================================
     VIEW: OVERVIEW (4 KPI Cards + 2-Column 5x5 Matrix & AI Executive Summary)
     ======================================================================== */
  if (activeNav === "overview") {
    return (
      <div className="wb-stack">
        <div className="wb-kpi-grid">
          <div className="wb-kpi-card">
            <span className="wb-kpi-card__label">
              {isEn ? "Peak Residual Risk (Max)" : "Điểm rủi ro cao nhất (Max)"}
            </span>
            <div className="wb-kpi-card__value">
              <span style={{ color: UNIFIED_SEVERITY_COLORS[academicReport.overallSeverity] }}>
                {formatScore(academicReport.overallScore)}/25
              </span>
              <span
                className="wb-live-pill__score"
                style={{ backgroundColor: UNIFIED_SEVERITY_COLORS[academicReport.overallSeverity] }}
              >
                {academicReport.overallSeverityLabel}
              </span>
            </div>
            <span className="wb-kpi-card__sub">
              {academicReport.risks.length} {isEn ? "active risk vectors" : "vector rủi ro"}
            </span>
          </div>

          <div className="wb-kpi-card">
            <span className="wb-kpi-card__label">
              {isEn ? "System Mean Risk" : "Điểm trung bình hệ thống (Mean)"}
            </span>
            <div className="wb-kpi-card__value">
              <span>{formatScore(academicReport.meanScore)}/25</span>
            </div>
            <span className="wb-kpi-card__sub">
              {academicReport.environment.shortTags.join(" · ")}
            </span>
          </div>

          <div className="wb-kpi-card">
            <span className="wb-kpi-card__label">
              {isEn ? "Control Coverage" : "Độ phủ kiểm soát"}
            </span>
            <div className="wb-kpi-card__value">
              <span>{controlCoveragePct}%</span>
            </div>
            <span className="wb-kpi-card__sub">
              {activeControls.length}/{totalControlsCount} {isEn ? "active" : "đang bật"} · Σw{" "}
              {Math.round(cappedSelectedWeight * 100)}%
            </span>
          </div>

          <div className="wb-kpi-card">
            <span className="wb-kpi-card__label">
              {isEn ? "AI & Custom Vectors" : "Rủi ro AI & Tự định nghĩa"}
            </span>
            <div className="wb-kpi-card__value">
              <span style={{ color: "#9333ea" }}>
                ✦ {aiRiskCount + activeBlueprintIds.length}
              </span>
            </div>
            <span className="wb-kpi-card__sub">
              {activeBlueprintIds.length} {isEn ? "custom blocks" : "khối tùy chỉnh"} ·{" "}
              {aiRiskCount} AI
            </span>
          </div>
        </div>

        <div className="wb-overview-split">
          <RiskDashboard
            language={language}
            assessment={dashboardAssessment}
            view="summary"
            selectedCell={matrixCellFilter}
            onCellClick={(likelihood, impact) => {
              setMatrixCellFilter({ likelihood, impact });
              setActiveNav("risks");
            }}
          />

          <div className="wb-stack">
            <section
              className="report__ai-box ai-surface"
              aria-label={isEn ? "AI Executive Overview" : "Đánh giá tổng quan từ AI"}
            >
              <div className="report__section-top">
                <div>
                  <span className="report__pattern-eyebrow">
                    {isEn ? "AI EXECUTIVE OVERVIEW" : "TỔNG QUAN TỪ AI"}
                  </span>
                  <h3>
                    {isEn
                      ? "✦ Architectural & Contextual Analysis"
                      : "✦ Phân tích Kiến trúc & Ngữ cảnh từ AI"}
                  </h3>
                </div>
                <span className="source-badge source-badge--ai">
                  ✦ {Math.round(academicReport.aiAnalysis.confidence * 100)}%
                </span>
              </div>

              <p className="ai-highlight-text">
                {academicReport.aiAnalysis.executiveSummary}
              </p>

              <ul className="report__ai-insights">
                {academicReport.aiAnalysis.scenarioObservations.map((ins) => (
                  <li key={ins}>{ins}</li>
                ))}
              </ul>
            </section>

            <section className="wb-card" style={{ gap: "0.65rem" }}>
              <div>
                <strong style={{ fontSize: "0.84rem" }}>
                  OWASP LLM Top 10 ({derivedOwaspStandards.length}):
                </strong>
                <div style={{ marginTop: "0.3rem" }}>
                  {derivedOwaspStandards.map((std) => (
                    <span key={std} className="std-tag">
                      {std}
                    </span>
                  ))}
                </div>
              </div>
              <div>
                <strong style={{ fontSize: "0.84rem" }}>
                  NIST AI RMF 1.0 ({derivedNistSubcategories.length}):
                </strong>
                <div style={{ marginTop: "0.3rem" }}>
                  {derivedNistSubcategories.map((sub) => (
                    <span key={sub} className="std-tag std-tag--nist">
                      {sub}
                    </span>
                  ))}
                </div>
              </div>
            </section>
          </div>
        </div>
      </div>
    );
  }

  /* ========================================================================
     VIEW: RISKS (Collapsible Risk Vector Cards + Filters)
     ======================================================================== */
  if (activeNav === "risks") {
    return (
      <RiskDashboard
        language={language}
        assessment={dashboardAssessment}
        view="list"
        selectedCell={matrixCellFilter}
        onClearCellFilter={() => setMatrixCellFilter(null)}
      />
    );
  }

  /* ========================================================================
     VIEW: TRACEABILITY MATRIX (Sticky Header + Filter + Export)
     ======================================================================== */
  function exportTraceCsv(): void {
    const header =
      "Risk ID,Name,Origin,Triggered By,Base Score,Context Score,Discount,Final Score,Severity,OWASP,NIST";
    const rows = academicReport.risks.map((r) => {
      const origin = r.isCustomBlueprint
        ? "Custom Blueprint"
        : r.id.startsWith("AI-")
          ? "AI Analysis"
          : "System Rule";
      const cols = [
        r.id,
        r.technical.name,
        origin,
        r.technical.triggeredBy.join(" | "),
        `${r.technical.baseLikelihood}x${r.technical.baseImpact}=${r.technical.baseScore}`,
        `${r.technical.contextLikelihood}x${r.technical.contextImpact}=${r.technical.contextScore}`,
        `-${Math.round(r.technical.discountWeight * 100)}%`,
        formatScore(r.score),
        r.severity,
        r.technical.owasp.join(" | "),
        r.technical.nist.join(" | "),
      ];
      return cols.map((c) => `"${String(c).replace(/"/g, '""')}"`).join(",");
    });
    downloadTextFile(
      `traceability-${systemName.toLowerCase().replace(/\s+/g, "-")}.csv`,
      [header, ...rows].join("\n"),
      "text/csv",
    );
  }

  function exportTraceMarkdown(): void {
    const lines = [
      `# Traceability Matrix — ${academicReport.answers.system_name}`,
      `- **Peak Score (Max):** ${formatScore(academicReport.overallScore)}/25 (${academicReport.overallSeverity})`,
      `- **Mean Score:** ${formatScore(academicReport.meanScore)}/25`,
      "",
      "| Risk ID | Name | Trigger | Base | Context | Discount | Final | OWASP | NIST |",
      "|---|---|---|---|---|---|---|---|---|",
      ...academicReport.risks.map(
        (r) =>
          `| ${r.id} | ${r.technical.name} | ${r.technical.triggeredBy.join(", ")} | ${r.technical.baseScore} | ${r.technical.contextScore} | -${Math.round(r.technical.discountWeight * 100)}% | ${formatScore(r.score)}/25 (${r.severity}) | ${r.technical.owasp.join(", ")} | ${r.technical.nist.join(", ")} |`,
      ),
    ];
    downloadTextFile(
      `traceability-${systemName.toLowerCase().replace(/\s+/g, "-")}.md`,
      lines.join("\n"),
      "text/markdown",
    );
  }

  const filteredTraceRisks = academicReport.risks.filter((r) => {
    if (!traceFilter.trim()) return true;
    const q = traceFilter.toLowerCase();
    return (
      r.id.toLowerCase().includes(q) ||
      r.technical.name.toLowerCase().includes(q) ||
      r.title.toLowerCase().includes(q) ||
      r.technical.owasp.some((o) => o.toLowerCase().includes(q)) ||
      r.technical.nist.some((n) => n.toLowerCase().includes(q))
    );
  });

  return (
    <section className="wb-card">
      <div className="wb-card__header">
        <div>
          <h2 className="wb-card__title">
            {isEn
              ? "Traceability Matrix (Block → Environment → Control → Final Score)"
              : "Ma trận Truy vết (Khối kiến trúc → Môi trường → Kiểm soát → Điểm cuối)"}
          </h2>
          <p className="wb-card__sub">
            {filteredTraceRisks.length}/{academicReport.risks.length}{" "}
            {isEn ? "mapped risk vectors" : "vector rủi ro được ánh xạ"}
          </p>
        </div>

        <div style={{ display: "flex", gap: "0.45rem", flexWrap: "wrap" }}>
          <input
            type="search"
            className="wb-search-input"
            placeholder={
              isEn ? "Filter OWASP, NIST, or ID..." : "Lọc theo mã OWASP, NIST, tên..."
            }
            value={traceFilter}
            onChange={(e) => setTraceFilter(e.target.value)}
          />
          <button type="button" className="button-secondary" onClick={exportTraceMarkdown}>
            ↓ Markdown
          </button>
          <button type="button" className="button-secondary" onClick={exportTraceCsv}>
            ↓ CSV
          </button>
        </div>
      </div>

      <div className="wb-table-wrap">
        <table className="wb-trace-table">
          <thead>
            <tr>
              <th scope="col">Risk Vector</th>
              <th scope="col">Origin</th>
              <th scope="col">Trigger</th>
              <th scope="col">Score Progression</th>
              <th scope="col">OWASP</th>
              <th scope="col">NIST AI RMF</th>
              <th scope="col">Controls</th>
            </tr>
          </thead>
          <tbody>
            {filteredTraceRisks.map((risk) => {
              const isAiOrCustom = risk.id.startsWith("AI-") || Boolean(risk.isCustomBlueprint);
              return (
                <tr key={risk.id}>
                  <td>
                    <code>{risk.id}</code>
                    <br />
                    <strong>{risk.technical.name}</strong>
                    <br />
                    <small>{risk.title}</small>
                  </td>
                  <td>
                    <span
                      className={`source-badge ${
                        isAiOrCustom ? "source-badge--ai" : "source-badge--system"
                      }`}
                    >
                      <span className="source-badge__icon" aria-hidden="true">
                        {isAiOrCustom ? "✦" : "▣"}
                      </span>
                      <span>
                        {risk.isCustomBlueprint
                          ? "Custom"
                          : risk.id.startsWith("AI-")
                            ? "AI"
                            : "System"}
                      </span>
                    </span>
                  </td>
                  <td>
                    {risk.technical.triggeredBy.map((src) => (
                      <div key={src}>
                        <code>{src}</code>
                      </div>
                    ))}
                  </td>
                  <td>
                    <div>
                      R₀:{" "}
                      <code>
                        {risk.technical.baseLikelihood}×{risk.technical.baseImpact}=
                        {risk.technical.baseScore}
                      </code>
                    </div>
                    <div>
                      R_ctx:{" "}
                      <code>
                        {risk.technical.contextLikelihood}×{risk.technical.contextImpact}=
                        {risk.technical.contextScore} (-
                        {(risk.technical.discountWeight * 100).toFixed(0)}%)
                      </code>
                    </div>
                    <div>
                      <strong style={{ color: UNIFIED_SEVERITY_COLORS[risk.severity] }}>
                        Final: {formatScore(risk.score)}/25 ({risk.severity})
                      </strong>
                    </div>
                  </td>
                  <td>
                    {risk.technical.owasp.map((item) => (
                      <div key={item}>
                        <span className="std-tag">{item}</span>
                      </div>
                    ))}
                  </td>
                  <td>
                    {risk.technical.nist.map((item) => (
                      <span key={item} className="std-tag std-tag--nist">
                        {item}
                      </span>
                    ))}
                  </td>
                  <td>
                    {risk.technical.appliedControlIds.length > 0 && (
                      <div>
                        {risk.technical.appliedControlIds.map((id) => (
                          <code key={id} className="ctrl-applied">
                            ✓ {id}
                          </code>
                        ))}
                      </div>
                    )}
                    {risk.technical.missingControlIds.length > 0 ? (
                      <div>
                        {risk.technical.missingControlIds.map((id) => (
                          <code key={id} className="ctrl-missing">
                            ! {id}
                          </code>
                        ))}
                      </div>
                    ) : (
                      <small>✓ Complete</small>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
}
