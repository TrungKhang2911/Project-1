import {
  createContext,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";

import { loadPreferences, savePreferences } from "../agentic/preferences";
import {
  buildRiskReport,
  type RiskReport as RiskReportData,
} from "../agentic/riskMap";
import type {
  AgenticPattern,
  AppMode,
  Audience,
  ClassificationResponse,
  CustomBlueprintCreate,
  CustomBlueprintRecord,
  CustomBlueprintsListResponse,
  HumanOversight,
  Language,
  PatternDetection,
  QuestionnaireAnswers,
  Resource,
  SavedAssessmentCreate,
  SavedAssessmentRecord,
  SavedAssessmentsListResponse,
  SensitiveData,
  ThemeMode,
  UserPreferences,
} from "../types";

export type NavRouteId =
  | "wizard"
  | "report"
  | "config"
  | "overview"
  | "risks"
  | "trace"
  | "blueprints"
  | "history";

const LOCAL_BLUEPRINTS_KEY = "ai_risk_studio_custom_blueprints_v1";

function loadLocalBlueprints(): CustomBlueprintRecord[] {
  try {
    const raw = localStorage.getItem(LOCAL_BLUEPRINTS_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed) ? (parsed as CustomBlueprintRecord[]) : [];
  } catch {
    return [];
  }
}

function saveLocalBlueprints(items: CustomBlueprintRecord[]): void {
  try {
    localStorage.setItem(LOCAL_BLUEPRINTS_KEY, JSON.stringify(items));
  } catch {
    // Ignore storage quota errors
  }
}

export function createSyntheticReportState(
  systemName: string,
  archNotes: string,
  primaryPattern: Exclude<AgenticPattern, "HUMAN_IN_THE_LOOP">,
  secondaryPatterns: AgenticPattern[],
  oversight: HumanOversight,
  audience: Audience,
  resources: Resource[],
  sensitiveData: SensitiveData[],
  language: Language,
): { detection: PatternDetection; answers: QuestionnaireAnswers } {
  const isEn = language === "en";
  const patternsSet = new Set<AgenticPattern>([primaryPattern, ...secondaryPatterns]);
  if (oversight !== "none") {
    patternsSet.add("HUMAN_IN_THE_LOOP");
  } else {
    patternsSet.delete("HUMAN_IN_THE_LOOP");
  }
  const ordered = [
    primaryPattern,
    ...[...patternsSet].filter((p) => p !== primaryPattern),
  ];

  const isMultiAgent = ordered.some((p) =>
    ["SEQUENTIAL", "PARALLEL", "COORDINATOR", "HIERARCHICAL", "SWARM"].includes(p),
  );

  const answers: QuestionnaireAnswers = {
    system_name: systemName.trim() || "AI Agent System",
    purpose:
      primaryPattern === "SINGLE_AGENT"
        ? "customer_support"
        : primaryPattern === "SEQUENTIAL" || primaryPattern === "PARALLEL"
          ? "data_analysis"
          : "task_automation",
    collaboration:
      primaryPattern === "SINGLE_AGENT" || primaryPattern === "REACT"
        ? "alone"
        : primaryPattern === "SEQUENTIAL"
          ? "pipeline"
          : primaryPattern === "PARALLEL"
            ? "parallel"
            : primaryPattern === "COORDINATOR" || primaryPattern === "HIERARCHICAL"
              ? "manager"
              : "team_chat",
    autonomy:
      oversight === "full"
        ? "approval_required"
        : oversight === "partial"
          ? "partial_auto"
          : "full_auto",
    audience,
    resources,
    sensitive_data: sensitiveData,
    purpose_details: archNotes,
  };

  const detection: PatternDetection = {
    primary_pattern: primaryPattern,
    patterns: ordered,
    human_oversight: oversight,
    is_multi_agent: isMultiAgent,
    confidence: 0.95,
    source: "rules",
    rule_patterns: ordered,
    llm_added_patterns: [],
    ai_insights: [],
    rationale: isEn
      ? `Architecture configuration: primary=${primaryPattern}, composite=[${ordered.join(", ")}], oversight=${oversight}.`
      : `Cấu hình kiến trúc: mẫu chính=${primaryPattern}, kết hợp=[${ordered.join(", ")}], giám sát=${oversight}.`,
    plain_summary: archNotes,
  };

  return { detection, answers };
}

function toSavePayload(report: RiskReportData): SavedAssessmentCreate {
  return {
    answers: report.answers,
    detection: report.detection,
    overall_score: report.overallScore,
    mean_score: report.meanScore,
    overall_severity: report.overallSeverity,
    overall_severity_label: report.overallSeverityLabel,
    oversight_note: report.oversightNote,
    top_actions: report.topActions,
    risks: report.risks.map((risk) => ({
      id: risk.id,
      title: risk.title,
      explanation: risk.explanation,
      likelihood: risk.likelihood,
      impact: risk.impact,
      score: risk.score,
      severity: risk.severity,
      severityLabel: risk.severityLabel,
      recommendations: risk.recommendations,
      adjustments: risk.adjustments,
    })),
  };
}

interface AssessmentContextValue {
  apiBaseUrl: string;
  preferences: UserPreferences;
  setMode: (mode: AppMode) => void;
  setLanguage: (language: Language) => void;
  setTheme: (theme: ThemeMode) => void;

  activeNav: NavRouteId;
  setActiveNav: (nav: NavRouteId) => void;

  /* Shared Configuration State */
  systemName: string;
  setSystemName: (val: string) => void;
  archNotes: string;
  setArchNotes: (val: string) => void;
  primaryPattern: Exclude<AgenticPattern, "HUMAN_IN_THE_LOOP">;
  setPrimaryPattern: (val: Exclude<AgenticPattern, "HUMAN_IN_THE_LOOP">) => void;
  secondaryPatterns: AgenticPattern[];
  setSecondaryPatterns: (val: AgenticPattern[]) => void;
  oversight: HumanOversight;
  setOversight: (val: HumanOversight) => void;
  audience: Audience;
  setAudience: (val: Audience) => void;
  resources: Resource[];
  setResources: (val: Resource[]) => void;
  sensitiveData: SensitiveData[];
  setSensitiveData: (val: SensitiveData[]) => void;
  activeControls: string[];
  setActiveControls: (val: string[]) => void;

  /* Custom Blueprints Library & Active Selection */
  customBlueprints: CustomBlueprintRecord[];
  activeBlueprintIds: string[];
  setActiveBlueprintIds: (ids: string[]) => void;
  createBlueprint: (payload: CustomBlueprintCreate, autoActivate?: boolean) => Promise<CustomBlueprintRecord>;
  deleteBlueprint: (blueprintId: string) => Promise<void>;

  /* Computed Report & Status */
  hasCompletedWizard: boolean;
  report: RiskReportData;
  isEvaluating: boolean;
  wizardKey: number;

  /* Matrix Cell Filter (Overview -> Risks jump) */
  matrixCellFilter: { likelihood: number; impact: number } | null;
  setMatrixCellFilter: (cell: { likelihood: number; impact: number } | null) => void;

  /* Persistence & History */
  savedId: string | null;
  history: SavedAssessmentRecord[];
  submitWizardAnswers: (answers: QuestionnaireAnswers) => Promise<void>;
  runTechnicalEvaluation: () => Promise<void>;
  persistCurrentReport: (targetReport?: RiskReportData) => Promise<string>;
  openSavedRecord: (record: SavedAssessmentRecord, targetMode?: AppMode) => void;
  deleteSavedRecord: (assessmentId: string) => Promise<void>;
  restartWizard: () => void;
}

const AssessmentContext = createContext<AssessmentContextValue | null>(null);

export function AssessmentProvider({
  apiBaseUrl,
  children,
}: {
  apiBaseUrl: string;
  children: ReactNode;
}): JSX.Element {
  const [preferences, setPreferences] = useState<UserPreferences>(() => loadPreferences());
  const [activeNav, setActiveNav] = useState<NavRouteId>(() =>
    loadPreferences().mode === "dev" ? "config" : "wizard",
  );

  const [systemName, setSystemName] = useState("Multi-Agent Enterprise Assistant");
  const [archNotes, setArchNotes] = useState(
    "Coordinator agent decomposes user requests and delegates to SQL/RAG and Email tool sub-agents.",
  );
  const [primaryPattern, setPrimaryPattern] =
    useState<Exclude<AgenticPattern, "HUMAN_IN_THE_LOOP">>("COORDINATOR");
  const [secondaryPatterns, setSecondaryPatterns] = useState<AgenticPattern[]>([
    "REACT",
    "HUMAN_IN_THE_LOOP",
  ]);
  const [oversight, setOversight] = useState<HumanOversight>("partial");
  const [audience, setAudience] = useState<Audience>("public");
  const [resources, setResources] = useState<Resource[]>([
    "internal_docs",
    "external_tools",
    "company_data",
  ]);
  const [sensitiveData, setSensitiveData] = useState<SensitiveData[]>(["personal"]);
  const [activeControls, setActiveControls] = useState<string[]>([
    "CTRL_SYS_PROMPT_SEP",
    "CTRL_GUARDRAILS",
  ]);

  /* Custom Blueprints state */
  const [customBlueprints, setCustomBlueprints] = useState<CustomBlueprintRecord[]>(() =>
    loadLocalBlueprints(),
  );
  const [activeBlueprintIds, setActiveBlueprintIds] = useState<string[]>([]);

  /* LLM Enrichment metadata preserved from /classify */
  const [llmMeta, setLlmMeta] = useState<{
    llm_added_patterns: AgenticPattern[];
    ai_insights: string[];
    rationale: string;
    confidence: number;
    source: "llm" | "rules";
  }>({
    llm_added_patterns: [],
    ai_insights: [],
    rationale: "",
    confidence: 0.95,
    source: "rules",
  });

  const [hasCompletedWizard, setHasCompletedWizard] = useState(false);
  const [isEvaluating, setIsEvaluating] = useState(false);
  const [wizardKey, setWizardKey] = useState(0);
  const [savedId, setSavedId] = useState<string | null>(null);
  const [history, setHistory] = useState<SavedAssessmentRecord[]>([]);
  const [matrixCellFilter, setMatrixCellFilter] = useState<{
    likelihood: number;
    impact: number;
  } | null>(null);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", preferences.theme);
    savePreferences(preferences);
  }, [preferences]);

  useEffect(() => {
    async function loadInitialBackendData(): Promise<void> {
      try {
        const [recRes, bpRes] = await Promise.all([
          fetch(`${apiBaseUrl}/api/v1/agentic/records`).catch(() => null),
          fetch(`${apiBaseUrl}/api/v1/agentic/blueprints`).catch(() => null),
        ]);
        if (recRes && recRes.ok) {
          const data = (await recRes.json()) as SavedAssessmentsListResponse;
          setHistory(data.records);
        }
        if (bpRes && bpRes.ok) {
          const bpData = (await bpRes.json()) as CustomBlueprintsListResponse;
          setCustomBlueprints(bpData.blueprints);
          saveLocalBlueprints(bpData.blueprints);
        }
      } catch {
        // Offline mode supported via localStorage
      }
    }
    void loadInitialBackendData();
  }, [apiBaseUrl]);

  /* Live reactive synthetic detection + answers from current form selections */
  const liveState = useMemo(() => {
    const base = createSyntheticReportState(
      systemName,
      archNotes,
      primaryPattern,
      secondaryPatterns,
      oversight,
      audience,
      resources,
      sensitiveData,
      preferences.language,
    );
    const mergedPatterns = [
      ...new Set<AgenticPattern>([
        ...base.detection.patterns,
        ...llmMeta.llm_added_patterns,
      ]),
    ];
    return {
      answers: base.answers,
      detection: {
        ...base.detection,
        patterns: mergedPatterns,
        llm_added_patterns: llmMeta.llm_added_patterns,
        ai_insights: llmMeta.ai_insights,
        rationale: llmMeta.rationale || base.detection.rationale,
        confidence: llmMeta.confidence,
        source: llmMeta.source,
      },
    };
  }, [
    systemName,
    archNotes,
    primaryPattern,
    secondaryPatterns,
    oversight,
    audience,
    resources,
    sensitiveData,
    preferences.language,
    llmMeta,
  ]);

  const activeBlueprints = useMemo(
    () => customBlueprints.filter((b) => activeBlueprintIds.includes(b.blueprint_id)),
    [customBlueprints, activeBlueprintIds],
  );

  const allCustomControls = useMemo(
    () => customBlueprints.filter((b) => b.category === "control"),
    [customBlueprints],
  );

  const report = useMemo(
    () =>
      buildRiskReport(
        liveState.detection,
        liveState.answers,
        activeControls,
        preferences.language,
        {
          activeBlueprints,
          allCustomControls,
        },
      ),
    [
      liveState.detection,
      liveState.answers,
      activeControls,
      preferences.language,
      activeBlueprints,
      allCustomControls,
    ],
  );

  function hydrateFieldsFromDetection(
    det: PatternDetection,
    ans: QuestionnaireAnswers,
  ): void {
    const nextPrimary: Exclude<AgenticPattern, "HUMAN_IN_THE_LOOP"> =
      det.primary_pattern === "HUMAN_IN_THE_LOOP" ? "SINGLE_AGENT" : det.primary_pattern;
    setPrimaryPattern(nextPrimary);
    setSecondaryPatterns(det.patterns.filter((p) => p !== nextPrimary));
    setOversight(det.human_oversight);
    setAudience(ans.audience);
    setResources(ans.resources);
    setSensitiveData(ans.sensitive_data);
    if (ans.system_name?.trim()) {
      setSystemName(ans.system_name.trim());
    }
    if (ans.purpose_details?.trim()) {
      setArchNotes(ans.purpose_details.trim());
    } else if (det.plain_summary?.trim()) {
      setArchNotes(det.plain_summary.trim());
    }
    setLlmMeta({
      llm_added_patterns: det.llm_added_patterns ?? [],
      ai_insights: det.ai_insights ?? [],
      rationale: det.rationale || "",
      confidence: det.confidence,
      source: det.source,
    });
  }

  function setMode(mode: AppMode): void {
    setPreferences((prev) => ({ ...prev, mode }));
    if (mode === "normal") {
      if (!["wizard", "report", "history"].includes(activeNav)) {
        setActiveNav(hasCompletedWizard ? "report" : "wizard");
      }
    } else {
      if (activeNav === "report") {
        setActiveNav("config");
      }
    }
  }

  function setLanguage(language: Language): void {
    setPreferences((prev) => ({ ...prev, language }));
  }

  function setTheme(theme: ThemeMode): void {
    setPreferences((prev) => ({ ...prev, theme }));
  }

  async function createBlueprint(
    payload: CustomBlueprintCreate,
    autoActivate = true,
  ): Promise<CustomBlueprintRecord> {
    let created: CustomBlueprintRecord;
    try {
      const res = await fetch(`${apiBaseUrl}/api/v1/agentic/blueprints`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (!res.ok) throw new Error("Backend blueprint creation failed");
      created = (await res.json()) as CustomBlueprintRecord;
    } catch {
      created = {
        ...payload,
        blueprint_id: `local_${Date.now().toString(36)}`,
        created_at: new Date().toISOString(),
      };
    }

    setCustomBlueprints((prev) => {
      const next = [created, ...prev];
      saveLocalBlueprints(next);
      return next;
    });

    if (autoActivate) {
      if (created.category === "control") {
        setActiveControls((prev) =>
          prev.includes(created.code) ? prev : [...prev, created.code],
        );
      } else {
        setActiveBlueprintIds((prev) =>
          prev.includes(created.blueprint_id) ? prev : [...prev, created.blueprint_id],
        );
      }
    }
    return created;
  }

  async function deleteBlueprint(blueprintId: string): Promise<void> {
    const target = customBlueprints.find((b) => b.blueprint_id === blueprintId);
    try {
      await fetch(
        `${apiBaseUrl}/api/v1/agentic/blueprints/${encodeURIComponent(blueprintId)}`,
        { method: "DELETE" },
      );
    } catch {
      // Offline mode
    }
    setCustomBlueprints((prev) => {
      const next = prev.filter((b) => b.blueprint_id !== blueprintId);
      saveLocalBlueprints(next);
      return next;
    });
    setActiveBlueprintIds((prev) => prev.filter((id) => id !== blueprintId));
    if (target && target.category === "control") {
      setActiveControls((prev) => prev.filter((c) => c !== target.code));
    }
  }

  async function persistCurrentReport(target?: RiskReportData): Promise<string> {
    const toPersist = target ?? report;
    const response = await fetch(`${apiBaseUrl}/api/v1/agentic/records`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(toSavePayload(toPersist)),
    });
    if (!response.ok) {
      throw new Error(
        preferences.language === "en"
          ? "Unable to save assessment record on the server."
          : "Không thể lưu kết quả đánh giá trên máy chủ.",
      );
    }
    const saved = (await response.json()) as SavedAssessmentRecord;
    setSavedId(saved.assessment_id);
    setHistory((prev) => [
      saved,
      ...prev.filter((item) => item.assessment_id !== saved.assessment_id),
    ]);
    return saved.assessment_id;
  }

  async function submitWizardAnswers(answers: QuestionnaireAnswers): Promise<void> {
    const isEn = preferences.language === "en";
    setIsEvaluating(true);
    try {
      let response: Response;
      try {
        response = await fetch(`${apiBaseUrl}/api/v1/agentic/classify`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(answers),
        });
      } catch {
        throw new Error(
          isEn
            ? "Unable to connect to the assessment server. Please try again later."
            : "Không kết nối được tới máy chủ đánh giá. Vui lòng thử lại sau.",
        );
      }
      if (!response.ok) {
        throw new Error(
          response.status === 422
            ? isEn
              ? "Invalid input data. Please review your answers."
              : "Câu trả lời chưa hợp lệ. Vui lòng kiểm tra lại."
            : isEn
              ? `Server error (status ${response.status}).`
              : `Máy chủ đang gặp sự cố (mã ${response.status}).`,
        );
      }
      const { detection } = (await response.json()) as ClassificationResponse;
      hydrateFieldsFromDetection(detection, answers);
      setHasCompletedWizard(true);
      setSavedId(null);

      const built = buildRiskReport(detection, answers, activeControls, preferences.language, {
        activeBlueprints,
        allCustomControls,
      });
      try {
        await persistCurrentReport(built);
      } catch {
        // Manual retry remains available
      }

      setActiveNav(preferences.mode === "dev" ? "overview" : "report");
      window.scrollTo({ top: 0, behavior: "smooth" });
    } finally {
      setIsEvaluating(false);
    }
  }

  async function runTechnicalEvaluation(): Promise<void> {
    setIsEvaluating(true);
    try {
      let enrichedMeta = llmMeta;
      try {
        const response = await fetch(`${apiBaseUrl}/api/v1/agentic/classify`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(liveState.answers),
        });
        if (response.ok) {
          const body = (await response.json()) as { detection: PatternDetection };
          const orderedPatterns =
            liveState.detection.rule_patterns ?? liveState.detection.patterns;
          const llmAdded = body.detection.patterns.filter(
            (p) => !orderedPatterns.includes(p),
          );
          enrichedMeta = {
            llm_added_patterns: llmAdded,
            ai_insights: body.detection.ai_insights ?? [],
            rationale: body.detection.rationale || liveState.detection.rationale,
            confidence: body.detection.confidence,
            source: body.detection.source,
          };
          setLlmMeta(enrichedMeta);
        }
      } catch {
        // Offline deterministic mode
      }

      setHasCompletedWizard(true);
      setSavedId(null);

      const baseRulePatterns =
        liveState.detection.rule_patterns ?? liveState.detection.patterns;
      const nextDetection: PatternDetection = {
        ...liveState.detection,
        patterns: [
          ...new Set<AgenticPattern>([
            ...baseRulePatterns,
            ...enrichedMeta.llm_added_patterns,
          ]),
        ],
        llm_added_patterns: enrichedMeta.llm_added_patterns,
        ai_insights: enrichedMeta.ai_insights,
        rationale: enrichedMeta.rationale || liveState.detection.rationale,
        confidence: enrichedMeta.confidence,
        source: enrichedMeta.source,
      };

      const finalReport = buildRiskReport(
        nextDetection,
        liveState.answers,
        activeControls,
        preferences.language,
        {
          activeBlueprints,
          allCustomControls,
        },
      );
      try {
        await persistCurrentReport(finalReport);
      } catch {
        // Offline mode
      }

      setActiveNav("overview");
      window.scrollTo({ top: 0, behavior: "smooth" });
    } finally {
      setIsEvaluating(false);
    }
  }

  function openSavedRecord(record: SavedAssessmentRecord, targetMode?: AppMode): void {
    const nextMode = targetMode ?? preferences.mode;
    hydrateFieldsFromDetection(record.detection, record.answers);
    setHasCompletedWizard(true);
    setSavedId(record.assessment_id);
    if (nextMode !== preferences.mode) {
      setPreferences((prev) => ({ ...prev, mode: nextMode }));
    }
    setActiveNav(nextMode === "dev" ? "overview" : "report");
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  async function deleteSavedRecord(assessmentId: string): Promise<void> {
    try {
      await fetch(`${apiBaseUrl}/api/v1/agentic/records/${encodeURIComponent(assessmentId)}`, {
        method: "DELETE",
      });
    } finally {
      setHistory((prev) => prev.filter((item) => item.assessment_id !== assessmentId));
      if (savedId === assessmentId) {
        setSavedId(null);
      }
    }
  }

  function restartWizard(): void {
    setSavedId(null);
    setWizardKey((k) => k + 1);
    setActiveNav("wizard");
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  return (
    <AssessmentContext.Provider
      value={{
        apiBaseUrl,
        preferences,
        setMode,
        setLanguage,
        setTheme,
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
        createBlueprint,
        deleteBlueprint,
        hasCompletedWizard,
        report,
        isEvaluating,
        wizardKey,
        matrixCellFilter,
        setMatrixCellFilter,
        savedId,
        history,
        submitWizardAnswers,
        runTechnicalEvaluation,
        persistCurrentReport,
        openSavedRecord,
        deleteSavedRecord,
        restartWizard,
      }}
    >
      {children}
    </AssessmentContext.Provider>
  );
}

export function useAssessment(): AssessmentContextValue {
  const ctx = useContext(AssessmentContext);
  if (!ctx) {
    throw new Error("useAssessment must be used inside AssessmentProvider.");
  }
  return ctx;
}
