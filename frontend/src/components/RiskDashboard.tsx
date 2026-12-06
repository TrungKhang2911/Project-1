import { useState } from "react";

import { formatScore } from "../agentic/riskMap";
import { UNIFIED_SEVERITY_COLORS } from "../agentic/severityPalette";
import type { AssessmentResponse, EvaluatedRiskResult, Language } from "../types";

interface RiskDashboardProps {
  assessment: AssessmentResponse | null;
  language?: Language;
  view?: "all" | "summary" | "list";
  onCellClick?: (likelihood: number, impact: number) => void;
  selectedCell?: { likelihood: number; impact: number } | null;
  onClearCellFilter?: () => void;
}

const SEVERITY_COLORS: Record<string, string> = UNIFIED_SEVERITY_COLORS;

function getSeverity(score: number): "Low" | "Medium" | "High" | "Critical" {
  if (score <= 5) return "Low";
  if (score <= 11) return "Medium";
  if (score <= 19) return "High";
  return "Critical";
}

export function isAiGeneratedRisk(risk: EvaluatedRiskResult): boolean {
  const id = risk.risk_id.toUpperCase();
  return id.startsWith("AI-") || id.startsWith("CUSTOM-");
}

function RiskOriginBadge({
  risk,
  isEn,
}: {
  risk: EvaluatedRiskResult;
  isEn: boolean;
}): JSX.Element {
  const id = risk.risk_id.toUpperCase();
  if (id.startsWith("AI-")) {
    return (
      <span className="source-badge source-badge--ai">
        <span className="source-badge__icon" aria-hidden="true">
          ✦
        </span>
        <span>{isEn ? "AI · Cross-Node" : "AI · Liên thành phần"}</span>
      </span>
    );
  }
  if (id.startsWith("CUSTOM-")) {
    return (
      <span className="source-badge source-badge--ai">
        <span className="source-badge__icon" aria-hidden="true">
          ✦
        </span>
        <span>{isEn ? "AI · Custom Node" : "AI · Tùy chỉnh"}</span>
      </span>
    );
  }
  return (
    <span className="source-badge source-badge--system">
      <span className="source-badge__icon" aria-hidden="true">
        ▣
      </span>
      <span>{isEn ? "System" : "Hệ thống"}</span>
    </span>
  );
}

export function RiskMatrix({
  matrix,
  isEn,
  onCellClick,
  selectedCell,
}: {
  matrix: number[][];
  isEn: boolean;
  onCellClick?: (likelihood: number, impact: number) => void;
  selectedCell?: { likelihood: number; impact: number } | null;
}): JSX.Element {
  return (
    <table className="risk-matrix">
      <caption>
        {isEn
          ? "5×5 Risk Heatmap (Likelihood × Impact) — Click cell to filter"
          : "Ma trận nhiệt 5×5 (Khả năng × Mức ảnh hưởng) — Nhấp ô để lọc"}
      </caption>
      <thead>
        <tr>
          <th scope="col">{isEn ? "L \\ I" : "L \\ I"}</th>
          {[1, 2, 3, 4, 5].map((impact) => (
            <th scope="col" key={impact}>
              I={impact}
            </th>
          ))}
        </tr>
      </thead>
      <tbody>
        {[5, 4, 3, 2, 1].map((likelihood) => (
          <tr key={likelihood}>
            <th scope="row">L={likelihood}</th>
            {[1, 2, 3, 4, 5].map((impact) => {
              const score = likelihood * impact;
              const severity = getSeverity(score);
              const count = matrix[likelihood - 1]?.[impact - 1] ?? 0;
              const isSelected =
                selectedCell?.likelihood === likelihood &&
                selectedCell?.impact === impact;
              return (
                <td key={impact} style={{ padding: 0 }}>
                  <button
                    type="button"
                    className={`wb-matrix-cell-btn${isSelected ? " wb-matrix-cell-btn--selected" : ""}`}
                    style={{
                      backgroundColor: SEVERITY_COLORS[severity],
                      color: "#ffffff",
                      opacity: count === 0 ? 0.52 : 1,
                    }}
                    onClick={() => onCellClick?.(likelihood, impact)}
                    aria-label={`${count} risks at likelihood ${likelihood}, impact ${impact}, ${severity}`}
                    title={`L=${likelihood} × I=${impact} = ${score} (${severity}) · ${count}`}
                  >
                    {count}
                  </button>
                </td>
              );
            })}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function CollapsibleRiskCard({
  risk,
  isEn,
  expanded,
  onToggle,
}: {
  risk: EvaluatedRiskResult;
  isEn: boolean;
  expanded: boolean;
  onToggle: () => void;
}): JSX.Element {
  const aiGenerated = isAiGeneratedRisk(risk);
  return (
    <article className={`wb-risk-item${aiGenerated ? " wb-risk-item--ai" : ""}`}>
      <button
        type="button"
        className="wb-risk-item__summary"
        onClick={onToggle}
        aria-expanded={expanded}
      >
        <div className="wb-risk-item__left">
          <div className="wb-risk-item__title-row">
            <RiskOriginBadge risk={risk} isEn={isEn} />
            <h4>
              <code>{risk.risk_id}</code> · {risk.risk_name}
            </h4>
          </div>
          <div className="wb-risk-item__meta">
            {isEn ? "Source:" : "Nguồn:"} <strong>{risk.source_component}</strong> ·{" "}
            {isEn ? "Base" : "Gốc"} {formatScore(risk.inherent_score)}/25 →{" "}
            {isEn ? "Final" : "Cuối"} <strong>{formatScore(risk.residual_score)}/25</strong>
          </div>
        </div>

        <div className="wb-risk-item__right">
          <span
            className="risk-card__severity"
            style={{ backgroundColor: SEVERITY_COLORS[risk.severity_level] }}
          >
            {risk.severity_level} · {formatScore(risk.residual_score)}/25
          </span>
          <span aria-hidden="true" style={{ fontSize: "0.85rem", opacity: 0.7 }}>
            {expanded ? "▴" : "▾"}
          </span>
        </div>
      </button>

      {expanded && (
        <div className="wb-risk-item__body">
          <p>{risk.attack_scenario}</p>
          <p>
            <strong>NIST AI RMF:</strong>{" "}
            {risk.nist_categories.map((cat) => (
              <span key={cat} className="std-tag std-tag--nist">
                {cat}
              </span>
            ))}
          </p>
          <p>
            <strong>{isEn ? "Recommended action:" : "Khuyến nghị khắc phục:"}</strong>{" "}
            {risk.recommended_action}
          </p>
          {risk.missing_mitigations.length > 0 ? (
            <div>
              <strong>{isEn ? "Missing controls:" : "Kiểm soát còn thiếu:"}</strong>
              <ul style={{ paddingLeft: "1.2rem", marginTop: "0.25rem" }}>
                {risk.missing_mitigations.map((mitigation) => (
                  <li key={mitigation}>{mitigation}</li>
                ))}
              </ul>
            </div>
          ) : (
            <p>
              ✓{" "}
              {isEn
                ? "All mapped controls for this risk are applied."
                : "Đã áp dụng đầy đủ các kiểm soát cho rủi ro này."}
            </p>
          )}
        </div>
      )}
    </article>
  );
}

export function RiskDashboard({
  assessment,
  language = "vi",
  view = "all",
  onCellClick,
  selectedCell,
  onClearCellFilter,
}: RiskDashboardProps): JSX.Element {
  const isEn = language === "en";
  const [sourceFilter, setSourceFilter] = useState<"all" | "system" | "ai">("all");
  const [severityFilter, setSeverityFilter] = useState<
    "all" | "Critical" | "High" | "Medium" | "Low"
  >("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});

  if (assessment === null) {
    return (
      <section aria-live="polite">
        {isEn
          ? "Submit an architecture configuration to view the risk assessment."
          : "Gửi cấu hình kiến trúc để xem kết quả đánh giá rủi ro."}
      </section>
    );
  }

  const systemRisks = assessment.results.filter((r) => !isAiGeneratedRisk(r));
  const aiRisks = assessment.results.filter((r) => isAiGeneratedRisk(r));

  const displayedRisks = assessment.results.filter((risk) => {
    if (sourceFilter === "system" && isAiGeneratedRisk(risk)) return false;
    if (sourceFilter === "ai" && !isAiGeneratedRisk(risk)) return false;
    if (severityFilter !== "all" && risk.severity_level !== severityFilter) return false;
    if (
      selectedCell &&
      (risk.residual_likelihood !== selectedCell.likelihood ||
        risk.residual_impact !== selectedCell.impact)
    ) {
      return false;
    }
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      const hit =
        risk.risk_id.toLowerCase().includes(q) ||
        risk.risk_name.toLowerCase().includes(q) ||
        risk.source_component.toLowerCase().includes(q) ||
        risk.attack_scenario.toLowerCase().includes(q);
      if (!hit) return false;
    }
    return true;
  });

  function toggleCard(key: string): void {
    setExpandedIds((prev) => ({ ...prev, [key]: !prev[key] }));
  }

  function setAllExpanded(open: boolean): void {
    const next: Record<string, boolean> = {};
    displayedRisks.forEach((r, idx) => {
      next[`${r.source_component}-${r.risk_id}-${idx}`] = open;
    });
    setExpandedIds(next);
  }

  return (
    <section className="risk-dashboard" aria-live="polite">
      {view !== "list" && (
        <>
          <div className="report__section-top">
            <h2>{isEn ? "5×5 Quantitative Matrix" : "Ma trận định lượng 5×5"}</h2>
            <div className="risk-dashboard__badges">
              <span className="source-badge source-badge--system">
                <span className="source-badge__icon" aria-hidden="true">
                  ▣
                </span>
                <span>
                  {isEn ? `System: ${systemRisks.length}` : `Hệ thống: ${systemRisks.length}`}
                </span>
              </span>
              <span className="source-badge source-badge--ai">
                <span className="source-badge__icon" aria-hidden="true">
                  ✦
                </span>
                <span>
                  {isEn ? `AI: ${aiRisks.length}` : `AI: ${aiRisks.length}`}
                </span>
              </span>
            </div>
          </div>

          <RiskMatrix
            matrix={assessment.risk_matrix_summary}
            isEn={isEn}
            onCellClick={onCellClick}
            selectedCell={selectedCell}
          />
        </>
      )}

      {view !== "summary" && (
        <>
          <div className="wb-filter-toolbar">
            <div className="source-filter-bar" role="group" aria-label="Filter by origin">
              <button
                type="button"
                className={`source-filter-btn${sourceFilter === "all" ? " source-filter-btn--active" : ""}`}
                onClick={() => setSourceFilter("all")}
              >
                {isEn
                  ? `All (${assessment.results.length})`
                  : `Tất cả (${assessment.results.length})`}
              </button>
              <button
                type="button"
                className={`source-filter-btn${sourceFilter === "system" ? " source-filter-btn--active" : ""}`}
                onClick={() => setSourceFilter("system")}
              >
                ▣ {isEn ? `System (${systemRisks.length})` : `Hệ thống (${systemRisks.length})`}
              </button>
              <button
                type="button"
                className={`source-filter-btn${sourceFilter === "ai" ? " source-filter-btn--active" : ""}`}
                onClick={() => setSourceFilter("ai")}
              >
                ✦ {isEn ? `AI (${aiRisks.length})` : `Phân tích AI (${aiRisks.length})`}
              </button>
            </div>

            <div style={{ display: "flex", flexWrap: "wrap", gap: "0.45rem", alignItems: "center" }}>
              <select
                value={severityFilter}
                onChange={(e) =>
                  setSeverityFilter(
                    e.target.value as "all" | "Critical" | "High" | "Medium" | "Low",
                  )
                }
                aria-label={isEn ? "Filter by severity" : "Lọc theo mức độ"}
                style={{ minHeight: "2.15rem", fontSize: "0.82rem" }}
              >
                <option value="all">{isEn ? "All Severities" : "Mọi mức độ"}</option>
                <option value="Critical">Critical (20–25)</option>
                <option value="High">High (12–19)</option>
                <option value="Medium">Medium (6–11)</option>
                <option value="Low">Low (1–5)</option>
              </select>

              <input
                type="search"
                className="wb-search-input"
                placeholder={isEn ? "Search risk ID, title..." : "Tìm mã, tên rủi ro..."}
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
              />

              <button
                type="button"
                className="button-secondary"
                style={{ padding: "0.4rem 0.65rem", fontSize: "0.78rem" }}
                onClick={() => setAllExpanded(true)}
              >
                {isEn ? "Expand all" : "Mở tất cả"}
              </button>
              <button
                type="button"
                className="button-secondary"
                style={{ padding: "0.4rem 0.65rem", fontSize: "0.78rem" }}
                onClick={() => setAllExpanded(false)}
              >
                {isEn ? "Collapse all" : "Thu gọn"}
              </button>
            </div>
          </div>

          {selectedCell && (
            <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
              <span className="pattern-pill">
                {isEn
                  ? `Matrix Filter: L=${selectedCell.likelihood} × I=${selectedCell.impact}`
                  : `Đang lọc ô Ma trận: L=${selectedCell.likelihood} × I=${selectedCell.impact}`}
              </span>
              {onClearCellFilter && (
                <button
                  type="button"
                  className="link-button"
                  onClick={onClearCellFilter}
                >
                  {isEn ? "Clear cell filter" : "Bỏ lọc ô"}
                </button>
              )}
            </div>
          )}

          <div className="risk-dashboard__results">
            {displayedRisks.length === 0 ? (
              <p className="report__empty-filter">
                {isEn
                  ? "No risk vectors match the current filters."
                  : "Không có rủi ro nào khớp với bộ lọc hiện tại."}
              </p>
            ) : (
              displayedRisks.map((risk, index) => {
                const key = `${risk.source_component}-${risk.risk_id}-${index}`;
                const expanded = expandedIds[key] ?? index === 0;
                return (
                  <CollapsibleRiskCard
                    key={key}
                    risk={risk}
                    isEn={isEn}
                    expanded={expanded}
                    onToggle={() => toggleCard(key)}
                  />
                );
              })
            )}
          </div>
        </>
      )}
    </section>
  );
}
