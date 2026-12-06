import { AppShell } from "./components/AppShell";
import { AssessmentWizard } from "./components/AssessmentWizard";
import { DevWorkbench } from "./components/DevWorkbench";
import { HistoryView } from "./components/HistoryView";
import { RiskReport } from "./components/RiskReport";
import { AssessmentProvider, useAssessment } from "./context/AssessmentContext";

const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL?.replace(/\/$/, "") ?? "http://localhost:8000";

function WorkspaceRouter(): JSX.Element {
  const {
    apiBaseUrl,
    preferences,
    activeNav,
    report,
    savedId,
    wizardKey,
    submitWizardAnswers,
    persistCurrentReport,
    restartWizard,
  } = useAssessment();

  if (activeNav === "wizard") {
    return (
      <AssessmentWizard
        key={`${wizardKey}-${preferences.language}`}
        language={preferences.language}
        onSubmit={submitWizardAnswers}
      />
    );
  }

  if (activeNav === "history") {
    return <HistoryView />;
  }

  if (activeNav === "report") {
    return (
      <RiskReport
        report={report}
        savedId={savedId}
        apiBaseUrl={apiBaseUrl}
        language={preferences.language}
        onSave={() => persistCurrentReport(report)}
        onRestart={restartWizard}
      />
    );
  }

  return <DevWorkbench />;
}

export function App(): JSX.Element {
  return (
    <AssessmentProvider apiBaseUrl={API_BASE_URL}>
      <AppShell>
        <WorkspaceRouter />
      </AppShell>
    </AssessmentProvider>
  );
}
