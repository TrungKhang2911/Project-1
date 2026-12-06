export interface ArchitectureNode {
  node_type: string;
  is_public: boolean;
  controls: string[];
  custom_description?: string;
}

export interface AssessmentRequest {
  architecture: ArchitectureNode[];
}

export interface ControlOption {
  control_id: string;
  description: string;
}

export interface ComponentOption {
  node_type: string;
  display_name: string;
  controls: ControlOption[];
}

export interface ComponentsResponse {
  components: ComponentOption[];
}

export interface EvaluatedRiskResult {
  source_component: string;
  risk_id: string;
  risk_name: string;
  nist_categories: string[];
  attack_scenario: string;
  inherent_score: number;
  residual_likelihood: number;
  residual_impact: number;
  residual_score: number;
  severity_level: "Low" | "Medium" | "High" | "Critical";
  recommended_action: string;
  missing_mitigations: string[];
}

export type RiskMatrix = number[][];

export interface AssessmentResponse {
  results: EvaluatedRiskResult[];
  overall_risk_score: number;
  overall_severity: "Low" | "Medium" | "High" | "Critical";
  risk_matrix_summary: RiskMatrix;
}

/* ------------------------------------------------------------------ */
/* Plain-language questionnaire (mirrors backend agentic_schema.py)    */
/* ------------------------------------------------------------------ */

export type Purpose =
  | "customer_support"
  | "content"
  | "data_analysis"
  | "task_automation"
  | "coding"
  | "other";
export type Collaboration =
  | "alone"
  | "pipeline"
  | "parallel"
  | "manager"
  | "team_chat"
  | "unsure";
export type Autonomy =
  | "answer_only"
  | "approval_required"
  | "partial_auto"
  | "full_auto";
export type Resource =
  | "internal_docs"
  | "web_search"
  | "external_tools"
  | "company_data";
export type Audience = "internal" | "public";
export type SensitiveData = "personal" | "financial" | "confidential";

export interface QuestionnaireAnswers {
  system_name?: string;
  purpose: Purpose;
  purpose_details?: string;
  scenarios?: string[];
  collaboration: Collaboration;
  autonomy: Autonomy;
  resources: Resource[];
  audience: Audience;
  sensitive_data: SensitiveData[];
}

export type AgenticPattern =
  | "SINGLE_AGENT"
  | "REACT"
  | "SEQUENTIAL"
  | "PARALLEL"
  | "COORDINATOR"
  | "HIERARCHICAL"
  | "SWARM"
  | "HUMAN_IN_THE_LOOP";

export type HumanOversight = "none" | "partial" | "full";

export interface PatternDetection {
  primary_pattern: AgenticPattern;
  patterns: AgenticPattern[];
  rule_patterns?: AgenticPattern[];
  llm_added_patterns?: AgenticPattern[];
  ai_insights?: string[];
  human_oversight: HumanOversight;
  is_multi_agent: boolean;
  confidence: number;
  rationale: string;
  plain_summary: string;
  source: "llm" | "rules";
}

export interface ClassificationResponse {
  detection: PatternDetection;
}

export interface SavedRiskItem {
  id: string;
  title: string;
  explanation: string;
  likelihood: number;
  impact: number;
  score: number;
  severity: "Low" | "Medium" | "High" | "Critical";
  severityLabel: string;
  recommendations: string[];
  adjustments: string[];
}

export interface SavedAssessmentCreate {
  answers: QuestionnaireAnswers;
  detection: PatternDetection;
  overall_score: number;
  mean_score?: number;
  overall_severity: "Low" | "Medium" | "High" | "Critical";
  overall_severity_label: string;
  oversight_note: string;
  top_actions: string[];
  risks: SavedRiskItem[];
}

export interface SavedAssessmentRecord extends SavedAssessmentCreate {
  assessment_id: string;
  created_at: string;
}

export interface SavedAssessmentsListResponse {
  records: SavedAssessmentRecord[];
}

/* ------------------------------------------------------------------ */
/* User Preferences & Customization Settings                           */
/* ------------------------------------------------------------------ */

export type ThemeMode = "light" | "dark";
export type Language = "vi" | "en";
export type AppMode = "normal" | "dev";

export interface UserPreferences {
  theme: ThemeMode;
  language: Language;
  mode: AppMode;
}

export type CustomBlueprintCategory = "pattern" | "component" | "control";

export type RiskKindType =
  | "injection"
  | "action"
  | "leak"
  | "integrity"
  | "control"
  | "cost";

export interface CustomBlueprintRisk {
  id: string;
  title: string;
  explanation: string;
  kind: RiskKindType;
  base_l: number;
  base_i: number;
  owasp: string[];
  nist: string[];
  mitigation_control_ids: string[];
  recommendation: string;
}

export interface CustomBlueprintCreate {
  code: string;
  name: string;
  description: string;
  category: CustomBlueprintCategory;
  risks: CustomBlueprintRisk[];
  discount_weight: number;
  protected_kinds: RiskKindType[];
  ai_generated: boolean;
}

export interface CustomBlueprintRecord extends CustomBlueprintCreate {
  blueprint_id: string;
  created_at: string;
}

export interface CustomBlueprintsListResponse {
  blueprints: CustomBlueprintRecord[];
}
