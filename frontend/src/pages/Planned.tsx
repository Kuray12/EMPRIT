import { Clock } from "lucide-react";
import { useModules } from "../components/Shell";
import { PageHeader } from "../components/Ui";

const PHASE_SCOPE: Record<number, string> = {
  2: "Attack surface core: scope, asset inventory, discovery engines, scan orchestration and findings.",
  3: "Vulnerability and API intelligence: CVE ingestion, asset correlation and API security assessment.",
  4: "Universal validation engine: Resolve & Revalidate for every finding.",
  5: "Threat intelligence: ransomware, brand monitoring, phishing analysis and cyber news.",
  6: "Security posture: rating engine, gap analysis and improvement plan.",
  7: "Enterprise operations: reports, engine and update management, integrations.",
};

/** Shown for modules that are not delivered yet. It never renders sample data. */
export function PlannedModulePage({ moduleKey }: { moduleKey: string }) {
  const q = useModules();
  const m = q.data?.items.find((x) => x.key === moduleKey);
  if (!m) return null;
  return (
    <>
      <PageHeader title={m.name} />
      <div className="planned">
        <Clock size={18} strokeWidth={1.75} aria-hidden />
        <div>
          <h2>Not available in this installation yet</h2>
          <p>{m.name} is delivered in <strong>Phase {m.phase}</strong>. {PHASE_SCOPE[m.phase] ?? ""}</p>
          <p className="ov-muted">No engine behind this view is deployed, so it stays empty instead of showing sample data. It activates automatically once the phase ships.</p>
        </div>
      </div>
    </>
  );
}
