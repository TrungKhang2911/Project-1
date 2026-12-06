import { useState } from "react";

import { UI_STRINGS } from "../agentic/preferences";
import {
  formatScore,
  getSeverityLabel,
  localizePatternInfo,
  PATTERN_DISPLAY_INFO,
} from "../agentic/riskMap";
import { UNIFIED_SEVERITY_COLORS } from "../agentic/severityPalette";
import { useAssessment } from "../context/AssessmentContext";

export function HistoryView(): JSX.Element {
  const {
    apiBaseUrl,
    preferences,
    savedId,
    history,
    openSavedRecord,
    deleteSavedRecord,
    persistCurrentReport,
  } = useAssessment();

  const [search, setSearch] = useState("");
  const [savingNow, setSavingNow] = useState(false);
  const isEn = preferences.language === "en";
  const strings = UI_STRINGS[preferences.language];

  const filtered = history.filter((item) => {
    if (!search.trim()) return true;
    const q = search.toLowerCase();
    return (
      (item.answers.system_name ?? "").toLowerCase().includes(q) ||
      item.detection.primary_pattern.toLowerCase().includes(q) ||
      item.overall_severity.toLowerCase().includes(q)
    );
  });

  async function handleSaveCurrentSnapshot(): Promise<void> {
    setSavingNow(true);
    try {
      await persistCurrentReport();
    } catch {
      // Ignored when backend is offline
    } finally {
      setSavingNow(false);
    }
  }

  return (
    <div className="wb-stack">
      <section className="wb-card">
        <div className="wb-card__header">
          <div>
            <h2 className="wb-card__title">{strings.historyHeading(history.length)}</h2>
            <p className="wb-card__sub">{strings.historySub}</p>
          </div>
          <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
            <input
              type="search"
              className="wb-search-input"
              placeholder={
                isEn ? "Filter by system or pattern..." : "Tìm theo tên hệ thống hoặc pattern..."
              }
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
            <button
              type="button"
              onClick={() => void handleSaveCurrentSnapshot()}
              disabled={savingNow}
            >
              {savingNow
                ? isEn
                  ? "Saving..."
                  : "Đang lưu..."
                : isEn
                  ? "+ Save Current Assessment"
                  : "+ Lưu bản đánh giá hiện tại"}
            </button>
          </div>
        </div>

        {filtered.length === 0 ? (
          <div className="dev-empty-state">
            <h3>
              {isEn ? "No saved assessment records" : "Chưa có bản ghi lịch sử phù hợp"}
            </h3>
            <p>
              {isEn
                ? "Run an evaluation or click Save Current Assessment above to store snapshots and export reports."
                : "Thực hiện đánh giá hoặc bấm Lưu bản đánh giá hiện tại để quản lý và xuất file báo cáo."}
            </p>
          </div>
        ) : (
          <ul className="history-list">
            {filtered.map((item) => {
              const patternInfo = localizePatternInfo(
                PATTERN_DISPLAY_INFO[item.detection.primary_pattern],
                preferences.language,
              );
              const severityLabel = getSeverityLabel(
                item.overall_severity,
                preferences.language,
              );
              const isCurrent = savedId === item.assessment_id;
              return (
                <li
                  key={item.assessment_id}
                  className={`history-item${isCurrent ? " history-item--active" : ""}`}
                >
                  <div className="history-item__info">
                    <div style={{ display: "flex", alignItems: "center", gap: "0.5rem", flexWrap: "wrap" }}>
                      <strong>{item.answers.system_name ?? strings.unnamedSystem}</strong>
                      <span className="pattern-pill">{item.detection.primary_pattern}</span>
                      <span
                        className="wb-live-pill__score"
                        style={{
                          backgroundColor: UNIFIED_SEVERITY_COLORS[item.overall_severity],
                        }}
                      >
                        Max {formatScore(item.overall_score)}/25 · {severityLabel}
                      </span>
                      {item.mean_score !== undefined && (
                        <small>
                          ({isEn ? "Mean" : "TB"} {formatScore(item.mean_score)}/25)
                        </small>
                      )}
                    </div>
                    <small>
                      {patternInfo.friendlyName} ·{" "}
                      {new Date(item.created_at).toLocaleString(
                        isEn ? "en-US" : "vi-VN",
                      )}
                    </small>
                  </div>

                  <div className="history-item__actions">
                    <button
                      type="button"
                      className="button-secondary"
                      onClick={() => openSavedRecord(item, "normal")}
                    >
                      {isEn ? "Open Guided" : "Mở (Phổ thông)"}
                    </button>
                    <button
                      type="button"
                      className="button-secondary"
                      onClick={() => openSavedRecord(item, "dev")}
                    >
                      {isEn ? "Open Technical" : "Mở (Kỹ thuật)"}
                    </button>
                    <a
                      className="button-link"
                      href={`${apiBaseUrl}/api/v1/agentic/records/${encodeURIComponent(item.assessment_id)}/export?format=json`}
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      ↓ JSON
                    </a>
                    <a
                      className="button-link"
                      href={`${apiBaseUrl}/api/v1/agentic/records/${encodeURIComponent(item.assessment_id)}/export?format=md`}
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      ↓ MD
                    </a>
                    <a
                      className="button-link"
                      href={`${apiBaseUrl}/api/v1/agentic/records/${encodeURIComponent(item.assessment_id)}/export?format=csv`}
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      ↓ CSV
                    </a>
                    <button
                      type="button"
                      className="link-button"
                      onClick={() => void deleteSavedRecord(item.assessment_id)}
                    >
                      {strings.deleteBtn}
                    </button>
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </div>
  );
}
