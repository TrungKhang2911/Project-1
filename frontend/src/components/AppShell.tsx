import { useState, type ReactNode } from "react";

import { formatScore, TECHNICAL_CONTROLS } from "../agentic/riskMap";
import { UNIFIED_SEVERITY_COLORS } from "../agentic/severityPalette";
import { useAssessment, type NavRouteId } from "../context/AssessmentContext";

interface NavItemDef {
  id: NavRouteId;
  icon: string;
  labelVi: string;
  labelEn: string;
  badge?: string | number;
}

interface NavGroupDef {
  groupVi: string;
  groupEn: string;
  items: NavItemDef[];
}

export function AppShell({ children }: { children: ReactNode }): JSX.Element {
  const {
    preferences,
    setMode,
    setLanguage,
    setTheme,
    activeNav,
    setActiveNav,
    systemName,
    setSystemName,
    activeControls,
    customBlueprints,
    report,
    history,
    isEvaluating,
    runTechnicalEvaluation,
    persistCurrentReport,
  } = useAssessment();

  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const isEn = preferences.language === "en";
  const isDev = preferences.mode === "dev";

  const customControlCount = customBlueprints.filter((b) => b.category === "control").length;
  const totalControls = Object.keys(TECHNICAL_CONTROLS).length + customControlCount;

  const guidedGroups: NavGroupDef[] = [
    {
      groupVi: "Đánh giá cơ bản",
      groupEn: "Guided Assessment",
      items: [
        {
          id: "wizard",
          icon: "✦",
          labelVi: "Khảo sát hệ thống",
          labelEn: "System Questionnaire",
        },
        {
          id: "report",
          icon: "📋",
          labelVi: "Báo cáo kết quả",
          labelEn: "Assessment Report",
          badge: report.risks.length,
        },
        {
          id: "history",
          icon: "🕘",
          labelVi: "Lịch sử đánh giá",
          labelEn: "Assessment History",
          badge: history.length > 0 ? history.length : undefined,
        },
      ],
    },
  ];

  const technicalGroups: NavGroupDef[] = [
    {
      groupVi: "Thiết lập & Tùy chỉnh",
      groupEn: "Configuration",
      items: [
        {
          id: "config",
          icon: "⚙",
          labelVi: "Cấu hình & Đối chiếu Điểm",
          labelEn: "Config & Score Ledger",
          badge: `${activeControls.length}/${totalControls}`,
        },
        {
          id: "blueprints",
          icon: "🧩",
          labelVi: "Tự định nghĩa Cấu trúc",
          labelEn: "Custom Blueprints",
          badge: customBlueprints.length > 0 ? customBlueprints.length : undefined,
        },
        {
          id: "wizard",
          icon: "✦",
          labelVi: "Khảo sát nhanh (Wizard)",
          labelEn: "Quick Wizard",
        },
      ],
    },
    {
      groupVi: "Báo cáo & Tiêu chuẩn",
      groupEn: "Analysis & Standards",
      items: [
        {
          id: "overview",
          icon: "📊",
          labelVi: "Tổng quan & Ma trận 5×5",
          labelEn: "Overview & 5×5 Matrix",
        },
        {
          id: "risks",
          icon: "🛡",
          labelVi: "Danh sách Rủi ro",
          labelEn: "Risk Vectors",
          badge: report.risks.length,
        },
        {
          id: "trace",
          icon: "🔗",
          labelVi: "Ma trận Truy vết OWASP/NIST",
          labelEn: "OWASP/NIST Traceability",
        },
      ],
    },
    {
      groupVi: "Lưu trữ",
      groupEn: "Records",
      items: [
        {
          id: "history",
          icon: "🕘",
          labelVi: "Lịch sử & Xuất báo cáo",
          labelEn: "History & Exports",
          badge: history.length > 0 ? history.length : undefined,
        },
      ],
    },
  ];

  const navGroups = isDev ? technicalGroups : guidedGroups;

  const viewTitles: Record<NavRouteId, { vi: string; en: string }> = {
    wizard: { vi: "Khảo sát kiến trúc hệ thống", en: "System Architecture Wizard" },
    report: { vi: "Báo cáo rủi ro bảo mật AI", en: "AI Security Risk Report" },
    config: { vi: "Cấu hình & Bảng Đối chiếu Điểm", en: "Configuration & Live Score Ledger" },
    blueprints: { vi: "Tự định nghĩa Cấu trúc & Kiểm soát mới", en: "Custom Architecture & Control Studio" },
    overview: { vi: "Tổng quan & Ma trận 5×5", en: "Overview & 5×5 Risk Matrix" },
    risks: { vi: "Danh sách Vector Rủi ro", en: "Evaluated Risk Vectors" },
    trace: { vi: "Ma trận Truy vết OWASP / NIST", en: "OWASP / NIST Traceability Matrix" },
    history: { vi: "Lịch sử & Xuất báo cáo", en: "Assessment History & Exports" },
  };

  function handleSelectNav(id: NavRouteId): void {
    setActiveNav(id);
    setMobileOpen(false);
  }

  const contentClass =
    activeNav === "wizard" || (!isDev && activeNav === "report")
      ? "wb-content wb-content--narrow"
      : "wb-content";

  return (
    <div
      className={[
        "wb-shell",
        collapsed ? "wb-shell--collapsed" : "",
        mobileOpen ? "wb-shell--mobile-open" : "",
      ]
        .filter(Boolean)
        .join(" ")}
    >
      <div
        className="wb-sidebar-backdrop"
        onClick={() => setMobileOpen(false)}
        aria-hidden="true"
      />

      <aside
        className="wb-sidebar"
        aria-label={isEn ? "Primary Sidebar Navigation" : "Thanh điều hướng chính"}
      >
        <div className="wb-sidebar__brand-row">
          {!collapsed && (
            <div className="wb-brand">
              <span className="wb-brand__logo" aria-hidden="true">
                ◆
              </span>
              <span className="wb-brand__title">AI Risk Studio</span>
            </div>
          )}
          <button
            type="button"
            className="wb-icon-btn"
            onClick={() => setCollapsed((c) => !c)}
            title={
              collapsed
                ? isEn
                  ? "Expand sidebar"
                  : "Mở rộng Sidebar"
                : isEn
                  ? "Collapse sidebar"
                  : "Thu gọn Sidebar"
            }
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
          >
            {collapsed ? "»" : "«"}
          </button>
        </div>

        <div
          className={`wb-mode-switcher${collapsed ? " wb-mode-switcher--collapsed" : ""}`}
          role="group"
          aria-label={isEn ? "Workspace Mode" : "Chế độ làm việc"}
        >
          <button
            type="button"
            className={`wb-mode-btn${!isDev ? " wb-mode-btn--active" : ""}`}
            onClick={() => setMode("normal")}
            title={isEn ? "Guided Mode" : "Chế độ Phổ thông"}
          >
            {collapsed ? "●" : isEn ? "Guided" : "Phổ thông"}
          </button>
          <button
            type="button"
            className={`wb-mode-btn${isDev ? " wb-mode-btn--active" : ""}`}
            onClick={() => setMode("dev")}
            title={isEn ? "Technical Mode" : "Chế độ Kỹ thuật"}
          >
            {collapsed ? "⌘" : isEn ? "Technical" : "Kỹ thuật"}
          </button>
        </div>

        <nav className="wb-nav">
          {navGroups.map((group) => (
            <div key={group.groupEn} className="wb-nav__group">
              {!collapsed && (
                <div className="wb-nav__label">
                  {isEn ? group.groupEn : group.groupVi}
                </div>
              )}
              {group.items.map((item) => {
                const active = activeNav === item.id;
                const label = isEn ? item.labelEn : item.labelVi;
                return (
                  <button
                    key={item.id}
                    type="button"
                    className={`wb-nav__item${active ? " wb-nav__item--active" : ""}`}
                    onClick={() => handleSelectNav(item.id)}
                    title={collapsed ? label : undefined}
                    aria-current={active ? "page" : undefined}
                  >
                    <span className="wb-nav__icon" aria-hidden="true">
                      {item.icon}
                    </span>
                    {!collapsed && (
                      <>
                        <span className="wb-nav__text">{label}</span>
                        {item.badge !== undefined && (
                          <span className="wb-nav__badge">{item.badge}</span>
                        )}
                      </>
                    )}
                  </button>
                );
              })}
            </div>
          ))}
        </nav>

        <div className="wb-sidebar__footer">
          {collapsed ? (
            <>
              <button
                type="button"
                className="wb-icon-btn"
                onClick={() => setLanguage(isEn ? "vi" : "en")}
                title={isEn ? "Switch to Tiếng Việt" : "Chuyển sang English"}
              >
                {isEn ? "EN" : "VI"}
              </button>
              <button
                type="button"
                className="wb-icon-btn"
                onClick={() => setTheme(preferences.theme === "dark" ? "light" : "dark")}
                title={isEn ? "Toggle theme" : "Đổi giao diện Sáng/Tối"}
              >
                {preferences.theme === "dark" ? "🌙" : "☀"}
              </button>
            </>
          ) : (
            <div className="wb-pref-row">
              <div className="wb-pref-seg" role="group" aria-label="Language">
                <button
                  type="button"
                  className={`wb-pref-btn${!isEn ? " wb-pref-btn--active" : ""}`}
                  onClick={() => setLanguage("vi")}
                >
                  VI
                </button>
                <button
                  type="button"
                  className={`wb-pref-btn${isEn ? " wb-pref-btn--active" : ""}`}
                  onClick={() => setLanguage("en")}
                >
                  EN
                </button>
              </div>

              <div className="wb-pref-seg" role="group" aria-label="Theme">
                <button
                  type="button"
                  className={`wb-pref-btn${preferences.theme === "light" ? " wb-pref-btn--active" : ""}`}
                  onClick={() => setTheme("light")}
                >
                  ☀ {isEn ? "Light" : "Sáng"}
                </button>
                <button
                  type="button"
                  className={`wb-pref-btn${preferences.theme === "dark" ? " wb-pref-btn--active" : ""}`}
                  onClick={() => setTheme("dark")}
                >
                  🌙 {isEn ? "Dark" : "Tối"}
                </button>
              </div>
            </div>
          )}
        </div>
      </aside>

      <div className="wb-stage">
        <header className="wb-topbar">
          <div className="wb-topbar__left">
            <button
              type="button"
              className="wb-icon-btn wb-mobile-menu-btn"
              onClick={() => setMobileOpen(true)}
              aria-label={isEn ? "Open navigation" : "Mở menu điều hướng"}
            >
              ☰
            </button>
            <h1 className="wb-topbar__view-title">
              {isEn ? viewTitles[activeNav].en : viewTitles[activeNav].vi}
            </h1>
            <span className="wb-topbar__sep" aria-hidden="true">
              /
            </span>
            <div className="wb-sysname-inline">
              <input
                type="text"
                className="wb-sysname-input"
                value={systemName}
                onChange={(e) => setSystemName(e.target.value)}
                aria-label={isEn ? "System Name" : "Tên hệ thống"}
                title={isEn ? "Click to edit system name" : "Nhấp để đổi tên hệ thống"}
              />
            </div>
          </div>

          <div className="wb-topbar__right">
            <div className="wb-live-pill">
              <span
                className="wb-live-pill__score"
                style={{ backgroundColor: UNIFIED_SEVERITY_COLORS[report.overallSeverity] }}
              >
                Max {formatScore(report.overallScore)}/25 · {report.overallSeverityLabel}
              </span>
              <span className="wb-live-pill__meta">
                {isEn ? "Mean" : "TB"} {formatScore(report.meanScore)}/25 · {report.risks.length}{" "}
                {isEn ? "risks" : "rủi ro"}
              </span>
            </div>

            {activeNav === "config" ? (
              <button
                type="button"
                className="wb-cta-btn"
                disabled={isEvaluating}
                onClick={() => void runTechnicalEvaluation()}
              >
                {isEvaluating
                  ? isEn
                    ? "Saving..."
                    : "Đang lưu..."
                  : isEn
                    ? "▶ Save & View Overview"
                    : "▶ Lưu & Xem Tổng quan"}
              </button>
            ) : activeNav === "overview" || activeNav === "risks" || activeNav === "trace" ? (
              <button
                type="button"
                className="wb-cta-btn"
                onClick={() => {
                  void persistCurrentReport()
                    .then(() => setActiveNav("history"))
                    .catch(() => setActiveNav("history"));
                }}
              >
                {isEn ? "↓ Save & Export" : "↓ Lưu & Xuất báo cáo"}
              </button>
            ) : null}
          </div>
        </header>

        <main className={contentClass}>{children}</main>
      </div>
    </div>
  );
}
