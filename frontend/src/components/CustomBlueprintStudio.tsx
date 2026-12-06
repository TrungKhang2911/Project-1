import { useState } from "react";

import { TECHNICAL_CONTROLS } from "../agentic/riskMap";
import { useAssessment } from "../context/AssessmentContext";
import type {
  CustomBlueprintCategory,
  RiskKindType,
} from "../types";

const ALL_KINDS: RiskKindType[] = [
  "injection",
  "action",
  "leak",
  "integrity",
  "control",
  "cost",
];

export function CustomBlueprintStudio(): JSX.Element {
  const {
    apiBaseUrl,
    preferences,
    customBlueprints,
    activeBlueprintIds,
    setActiveBlueprintIds,
    activeControls,
    setActiveControls,
    createBlueprint,
    deleteBlueprint,
    setActiveNav,
  } = useAssessment();

  const isEn = preferences.language === "en";

  const [category, setCategory] = useState<CustomBlueprintCategory>("component");
  const [name, setName] = useState("");
  const [code, setCode] = useState("");
  const [description, setDescription] = useState("");

  /* Fields for pattern / component blueprint */
  const [riskId, setRiskId] = useState("CUSTOM_RISK_01");
  const [riskTitle, setRiskTitle] = useState("");
  const [riskKind, setRiskKind] = useState<RiskKindType>("action");
  const [baseL, setBaseL] = useState<number>(3);
  const [baseI, setBaseI] = useState<number>(4);
  const [owaspText, setOwaspText] = useState("OWASP LLM06:2025 Excessive Agency");
  const [nistText, setNistText] = useState("MAP 4.1, MANAGE 2.2");
  const [mitigationIds, setMitigationIds] = useState<string[]>(["CTRL_GUARDRAILS"]);
  const [recommendation, setRecommendation] = useState("");

  /* Fields for custom security control */
  const [discountPct, setDiscountPct] = useState<number>(25);
  const [protectedKinds, setProtectedKinds] = useState<RiskKindType[]>([
    "injection",
    "leak",
  ]);

  /* Gemini AI Assist state */
  const [aiLoading, setAiLoading] = useState(false);
  const [aiNote, setAiNote] = useState<{ text: string; source: "llm" | "fallback" } | null>(
    null,
  );
  const [aiError, setAiError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const builtInControls = Object.values(TECHNICAL_CONTROLS);

  function toggleItem<T extends string>(
    list: T[],
    item: T,
    setter: (next: T[]) => void,
  ): void {
    setter(list.includes(item) ? list.filter((x) => x !== item) : [...list, item]);
  }

  async function handleAnalyzeWithGemini(): Promise<void> {
    if (!name.trim() || !description.trim()) {
      setAiError(
        isEn
          ? "Please enter both a Name and a short Description first."
          : "Vui lòng nhập Tên cấu trúc và Mô tả ngắn trước khi phân tích.",
      );
      return;
    }
    setAiLoading(true);
    setAiError(null);
    setAiNote(null);
    try {
      const targetLayer = category === "control" ? 3 : 1;
      const response = await fetch(`${apiBaseUrl}/api/v1/agentic/analyze-custom-node`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          layer: targetLayer,
          name: name.trim(),
          description: description.trim(),
          language: preferences.language,
        }),
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const data = (await response.json()) as {
        suggestion: {
          suggested_code: string;
          rationale: string;
          source: "llm" | "fallback";
          discount_w: number;
          target_kinds: RiskKindType[];
          emitted_risk: {
            risk_id: string;
            title: string;
            kind: RiskKindType;
            base_l: number;
            base_i: number;
            owasp: string[];
            nist: string[];
            applicable_controls: string[];
          } | null;
        };
      };
      const s = data.suggestion;
      setCode(s.suggested_code);
      setAiNote({ text: s.rationale, source: s.source });

      if (category === "control") {
        setDiscountPct(Math.max(5, Math.min(80, Math.round(s.discount_w * 100) || 25)));
        if (s.target_kinds && s.target_kinds.length > 0) {
          setProtectedKinds(s.target_kinds);
        }
      } else if (s.emitted_risk) {
        setRiskId(s.emitted_risk.risk_id);
        setRiskTitle(s.emitted_risk.title);
        setRiskKind(s.emitted_risk.kind);
        setBaseL(s.emitted_risk.base_l);
        setBaseI(s.emitted_risk.base_i);
        setOwaspText(s.emitted_risk.owasp.join(", "));
        setNistText(s.emitted_risk.nist.join(", "));
        if (s.emitted_risk.applicable_controls.length > 0) {
          setMitigationIds(s.emitted_risk.applicable_controls);
        }
      }
    } catch (err: unknown) {
      setAiError(
        err instanceof Error
          ? isEn
            ? `AI Analyzer unavailable (${err.message}). You can still configure parameters manually.`
            : `Không kết nối được AI (${err.message}). Bạn vẫn có thể điền thông số thủ công.`
          : isEn
            ? "AI analysis failed."
            : "Phân tích AI thất bại.",
      );
    } finally {
      setAiLoading(false);
    }
  }

  async function handleSaveBlueprint(e: React.FormEvent): Promise<void> {
    e.preventDefault();
    if (!name.trim() || !description.trim()) return;
    setSaving(true);
    try {
      const normalizedCode =
        code.trim().toUpperCase().replace(/[^A-Z0-9_]/g, "_") ||
        `${category === "control" ? "CTRL_CUSTOM_" : "BP_"}${Date.now().toString().slice(-4)}`;

      await createBlueprint(
        {
          code: normalizedCode,
          name: name.trim(),
          description: description.trim(),
          category,
          risks:
            category === "control"
              ? []
              : [
                  {
                    id:
                      riskId.trim().toUpperCase().replace(/[^A-Z0-9_-]/g, "_") ||
                      `CUSTOM_${Date.now().toString().slice(-3)}`,
                    title:
                      riskTitle.trim() ||
                      (isEn ? `${name.trim()} Security Exposure` : `Rủi ro từ ${name.trim()}`),
                    explanation: description.trim(),
                    kind: riskKind,
                    base_l: baseL,
                    base_i: baseI,
                    owasp: owaspText
                      .split(",")
                      .map((s) => s.trim())
                      .filter(Boolean),
                    nist: nistText
                      .split(",")
                      .map((s) => s.trim())
                      .filter(Boolean),
                    mitigation_control_ids: mitigationIds,
                    recommendation:
                      recommendation.trim() ||
                      (isEn
                        ? `Enforce strict input validation and least-privilege controls for ${name.trim()}.`
                        : `Thiết lập kiểm tra dữ liệu và giới hạn đặc quyền tối thiểu cho ${name.trim()}.`),
                  },
                ],
          discount_weight: category === "control" ? discountPct / 100 : 0.25,
          protected_kinds: category === "control" ? protectedKinds : [],
          ai_generated: aiNote?.source === "llm",
        },
        true,
      );

      setName("");
      setCode("");
      setDescription("");
      setRiskTitle("");
      setRecommendation("");
      setAiNote(null);
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="wb-stack">
      <form className="wb-card" onSubmit={(e) => void handleSaveBlueprint(e)}>
        <div className="wb-card__header">
          <div>
            <h2 className="wb-card__title">
              {isEn
                ? "Define New Architecture Structure or Security Control"
                : "Tự định nghĩa Cấu trúc Kiến trúc hoặc Kiểm soát mới"}
            </h2>
            <p className="wb-card__sub">
              {isEn
                ? "Saved structures immediately become selectable chips in Config & Score Ledger."
                : "Cấu trúc sau khi lưu sẽ xuất hiện ngay thành nút chọn chính thức trong màn hình Cấu hình & Đối chiếu Điểm."}
            </p>
          </div>
          <button
            type="button"
            className="button-secondary"
            onClick={() => setActiveNav("config")}
          >
            {isEn ? "← Back to Config & Ledger" : "← Quay lại Cấu hình & Bảng điểm"}
          </button>
        </div>

        {/* Step 1: Choose Category */}
        <div className="wb-seg-tabs" role="tablist">
          <button
            type="button"
            className={`wb-seg-tab${category === "pattern" ? " wb-seg-tab--active" : ""}`}
            onClick={() => setCategory("pattern")}
          >
            1 · {isEn ? "New Agent Pattern" : "Mẫu Điều phối / Agent mới"}
          </button>
          <button
            type="button"
            className={`wb-seg-tab${category === "component" ? " wb-seg-tab--active" : ""}`}
            onClick={() => setCategory("component")}
          >
            2 · {isEn ? "New Component / Tool / Model" : "Thành phần / Công cụ / Model mới"}
          </button>
          <button
            type="button"
            className={`wb-seg-tab${category === "control" ? " wb-seg-tab--active" : ""}`}
            onClick={() => setCategory("control")}
          >
            3 · {isEn ? "New Security Control (-w%)" : "Biện pháp Kiểm soát mới (-w%)"}
          </button>
        </div>

        <div className="dev-form__two-col">
          <label>
            <span>{isEn ? "Structure Name" : "Tên cấu trúc mới"}</span>
            <input
              type="text"
              className="wizard__text-input"
              placeholder={
                category === "pattern"
                  ? isEn
                    ? "e.g. Browser-Use Autonomous Agent"
                    : "VD: Browser-Use Agent điều khiển trình duyệt"
                  : category === "component"
                    ? isEn
                      ? "e.g. Neo4j GraphRAG / Fraud ML Model"
                      : "VD: Neo4j GraphRAG / Mô hình ML chấm điểm tín dụng"
                    : isEn
                      ? "e.g. Internal Regex & AST Output Filter"
                      : "VD: Bộ lọc AST kiểm duyệt câu lệnh SQL nội bộ"
              }
              value={name}
              onChange={(e) => setName(e.target.value)}
              required
            />
          </label>

          <label>
            <span>{isEn ? "Code Identifier (Optional)" : "Mã định danh ngắn (Tự sinh nếu để trống)"}</span>
            <input
              type="text"
              className="wizard__text-input"
              placeholder={category === "control" ? "CTRL_SQL_AST_GUARD" : "BROWSER_AGENT"}
              value={code}
              onChange={(e) => setCode(e.target.value)}
            />
          </label>
        </div>

        <div className="flow-ai-assist-box" style={{ padding: "0.95rem 1.05rem", border: "1px solid #d8b4fe", borderLeft: "4px solid #7c3aed", borderRadius: "0.65rem" }}>
          <label>
            <span>
              {isEn
                ? "How does this structure work? (1–2 sentences for Gemini AI parameter analysis)"
                : "Mô tả ngắn nguyên lý hoạt động (1–2 câu để Gemini AI tự động tính thông số)"}
            </span>
            <textarea
              rows={2}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder={
                isEn
                  ? "Describe data access, actions executed, or how this control blocks attacks..."
                  : "Mô tả dữ liệu truy cập, thao tác thực thi hoặc cơ chế chặn tấn công của cấu trúc này..."
              }
              required
            />
          </label>
          <div style={{ display: "flex", alignItems: "center", gap: "0.65rem", flexWrap: "wrap", marginTop: "0.4rem" }}>
            <button
              type="button"
              onClick={() => void handleAnalyzeWithGemini()}
              disabled={aiLoading}
              style={{ background: "linear-gradient(135deg, #7c3aed, #5b21b6)" }}
            >
              ✦{" "}
              {aiLoading
                ? isEn
                  ? "Analyzing with Gemini AI..."
                  : "Đang phân tích bằng Gemini AI..."
                : isEn
                  ? "Auto-Suggest Parameters with Gemini AI"
                  : "Để Gemini AI đề xuất thông số & rủi ro"}
            </button>
          </div>
          {aiError && (
            <p style={{ margin: "0.4rem 0 0", color: "var(--sev-crit)", fontSize: "0.82rem", fontWeight: 600 }}>
              {aiError}
            </p>
          )}
          {aiNote && (
            <p style={{ margin: "0.45rem 0 0", fontSize: "0.83rem", color: "var(--text-secondary)" }}>
              <strong>{aiNote.source === "llm" ? "✦ Gemini AI:" : "▣ Heuristic:"}</strong>{" "}
              {aiNote.text}
            </p>
          )}
        </div>

        {/* Parameters Section */}
        {category !== "control" ? (
          <div className="wb-env-box">
            <div className="wb-env-box__title">
              {isEn
                ? `Emitted Baseline Risk: R₀ = L₀(${baseL}) × I₀(${baseI}) = ${baseL * baseI}/25`
                : `Rủi ro gốc phát sinh từ cấu trúc này: R₀ = L₀(${baseL}) × I₀(${baseI}) = ${baseL * baseI}/25`}
            </div>

            <div className="dev-form__three-col">
              <label>
                <span>{isEn ? "Risk ID" : "Mã rủi ro"}</span>
                <input
                  type="text"
                  className="wizard__text-input"
                  value={riskId}
                  onChange={(e) => setRiskId(e.target.value)}
                />
              </label>
              <label>
                <span>{isEn ? "Risk Title" : "Tên rủi ro phát sinh"}</span>
                <input
                  type="text"
                  className="wizard__text-input"
                  placeholder={isEn ? "e.g. DOM Prompt Injection" : "VD: Thao túng DOM trình duyệt"}
                  value={riskTitle}
                  onChange={(e) => setRiskTitle(e.target.value)}
                />
              </label>
              <label>
                <span>{isEn ? "Risk Domain" : "Nhóm bản chất rủi ro"}</span>
                <select
                  value={riskKind}
                  onChange={(e) => setRiskKind(e.target.value as RiskKindType)}
                >
                  {ALL_KINDS.map((k) => (
                    <option key={k} value={k}>
                      {k}
                    </option>
                  ))}
                </select>
              </label>
            </div>

            <div className="dev-form__two-col">
              <label>
                <span>
                  {isEn ? `Base Likelihood L₀ (1–5): ${baseL}` : `Khả năng xảy ra gốc L₀ (1–5): ${baseL}`}
                </span>
                <input
                  type="range"
                  min={1}
                  max={5}
                  value={baseL}
                  onChange={(e) => setBaseL(Number(e.target.value))}
                />
              </label>
              <label>
                <span>
                  {isEn ? `Base Impact I₀ (1–5): ${baseI}` : `Mức ảnh hưởng gốc I₀ (1–5): ${baseI}`}
                </span>
                <input
                  type="range"
                  min={1}
                  max={5}
                  value={baseI}
                  onChange={(e) => setBaseI(Number(e.target.value))}
                />
              </label>
            </div>

            <div className="dev-form__two-col">
              <label>
                <span>OWASP</span>
                <input
                  type="text"
                  className="wizard__text-input"
                  value={owaspText}
                  onChange={(e) => setOwaspText(e.target.value)}
                />
              </label>
              <label>
                <span>NIST AI RMF</span>
                <input
                  type="text"
                  className="wizard__text-input"
                  value={nistText}
                  onChange={(e) => setNistText(e.target.value)}
                />
              </label>
            </div>

            <div>
              <span style={{ fontSize: "0.82rem", fontWeight: 600, display: "block", marginBottom: "0.4rem" }}>
                {isEn
                  ? "Compatible Security Controls (that can discount this risk):"
                  : "Chọn các Kiểm soát Kỹ thuật có thể giảm thiểu rủi ro này:"}
              </span>
              <div className="wb-chip-grid">
                {builtInControls.map((ctrl) => {
                  const active = mitigationIds.includes(ctrl.id);
                  return (
                    <button
                      key={ctrl.id}
                      type="button"
                      className={`wb-pattern-chip${active ? " wb-pattern-chip--active" : ""}`}
                      onClick={() => toggleItem(mitigationIds, ctrl.id, setMitigationIds)}
                    >
                      <span>{active ? "✓" : "+"}</span>
                      <code>{ctrl.id}</code>
                      <span>(-{Math.round(ctrl.weight * 100)}%)</span>
                    </button>
                  );
                })}
              </div>
            </div>
          </div>
        ) : (
          <div className="wb-env-box">
            <div className="wb-env-box__title">
              {isEn
                ? `Custom Control Discount Weight: w = -${discountPct}%`
                : `Trọng số giảm thiểu của kiểm soát mới: w = -${discountPct}%`}
            </div>
            <label>
              <span>
                {isEn
                  ? `Reduction Percentage w (5% – 80%): ${discountPct}%`
                  : `Mức giảm rủi ro w (5% – 80%): ${discountPct}%`}
              </span>
              <input
                type="range"
                min={5}
                max={80}
                step={5}
                value={discountPct}
                onChange={(e) => setDiscountPct(Number(e.target.value))}
              />
            </label>

            <div>
              <span style={{ fontSize: "0.82rem", fontWeight: 600, display: "block", marginBottom: "0.4rem" }}>
                {isEn
                  ? "Target Risk Domains protected by this control:"
                  : "Các nhóm rủi ro được kiểm soát này bảo vệ:"}
              </span>
              <div className="wb-chip-grid">
                {ALL_KINDS.map((k) => {
                  const active = protectedKinds.includes(k);
                  return (
                    <button
                      key={k}
                      type="button"
                      className={`wb-pattern-chip${active ? " wb-pattern-chip--active" : ""}`}
                      onClick={() => toggleItem(protectedKinds, k, setProtectedKinds)}
                    >
                      <span>{active ? "✓" : "+"}</span>
                      <code>{k}</code>
                    </button>
                  );
                })}
              </div>
            </div>
          </div>
        )}

        <div className="wizard__nav">
          <span className="dev-formula-hint">
            {isEn
              ? "Automatically activated upon saving."
              : "Sau khi lưu sẽ tự động bật trong cấu hình hiện tại."}
          </span>
          <button type="submit" disabled={saving}>
            {saving
              ? isEn
                ? "Saving..."
                : "Đang lưu..."
              : isEn
                ? "+ Save Structure to System Catalog"
                : "+ Lưu vào Thư viện Hệ thống"}
          </button>
        </div>
      </form>

      {/* Saved Custom Blueprints Library */}
      <section className="wb-card">
        <div className="wb-card__header">
          <div>
            <h2 className="wb-card__title">
              {isEn
                ? `Saved Custom Structures (${customBlueprints.length})`
                : `Thư viện Cấu trúc Tùy chỉnh đã lưu (${customBlueprints.length})`}
            </h2>
            <p className="wb-card__sub">
              {isEn
                ? "Toggle any structure on or off to include it in your active system evaluation."
                : "Bật/tắt để đưa cấu trúc vào phép tính điểm của hệ thống hiện tại."}
            </p>
          </div>
        </div>

        {customBlueprints.length === 0 ? (
          <div className="dev-empty-state" style={{ padding: "1.5rem" }}>
            <p style={{ margin: 0 }}>
              {isEn
                ? "No custom structures defined yet. Create your first custom Agent, Component, or Control above."
                : "Chưa có cấu trúc tùy chỉnh nào. Hãy tạo Mẫu Agent, Thành phần hoặc Kiểm soát mới ở biểu mẫu bên trên."}
            </p>
          </div>
        ) : (
          <div className="wb-blueprint-grid">
            {customBlueprints.map((bp) => {
              const isActive =
                bp.category === "control"
                  ? activeControls.includes(bp.code)
                  : activeBlueprintIds.includes(bp.blueprint_id);

              function toggleActive(): void {
                if (bp.category === "control") {
                  setActiveControls(
                    isActive
                      ? activeControls.filter((c) => c !== bp.code)
                      : [...activeControls, bp.code],
                  );
                } else {
                  setActiveBlueprintIds(
                    isActive
                      ? activeBlueprintIds.filter((id) => id !== bp.blueprint_id)
                      : [...activeBlueprintIds, bp.blueprint_id],
                  );
                }
              }

              return (
                <article
                  key={bp.blueprint_id}
                  className={`wb-blueprint-card${isActive ? " wb-blueprint-card--active" : ""}`}
                >
                  <div style={{ display: "grid", gap: "0.3rem" }}>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "0.4rem" }}>
                      <code>{bp.code}</code>
                      <span className="pattern-pill">
                        {bp.category === "pattern"
                          ? isEn
                            ? "Agent Pattern"
                            : "Mẫu Agent"
                          : bp.category === "component"
                            ? isEn
                              ? "Component"
                              : "Thành phần"
                            : `Control -${Math.round(bp.discount_weight * 100)}%`}
                      </span>
                    </div>
                    <strong>{bp.name}</strong>
                    <small style={{ color: "var(--text-muted)" }}>{bp.description}</small>
                    {bp.category !== "control" && bp.risks[0] && (
                      <code style={{ fontSize: "0.75rem", color: "var(--brand-text)" }}>
                        {bp.risks[0].id}: L₀={bp.risks[0].base_l} × I₀={bp.risks[0].base_i} ={" "}
                        {bp.risks[0].base_l * bp.risks[0].base_i}/25
                      </code>
                    )}
                  </div>

                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "0.5rem", paddingTop: "0.4rem" }}>
                    <button
                      type="button"
                      className={isActive ? "wb-cta-btn" : "button-secondary"}
                      style={{ padding: "0.35rem 0.7rem", fontSize: "0.78rem" }}
                      onClick={toggleActive}
                    >
                      {isActive
                        ? isEn
                          ? "✓ Active in System"
                          : "✓ Đang bật"
                        : isEn
                          ? "+ Enable"
                          : "+ Bật vào cấu hình"}
                    </button>
                    <button
                      type="button"
                      className="link-button"
                      onClick={() => void deleteBlueprint(bp.blueprint_id)}
                    >
                      {isEn ? "Delete" : "Xóa"}
                    </button>
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}
