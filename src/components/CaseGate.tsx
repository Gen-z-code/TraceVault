import { Briefcase } from "lucide-react";
import { Link } from "react-router-dom";
import { useQuery } from "../hooks/useQuery";
import { api } from "../services/api";
import { useApp } from "../stores/app";
import type { Case } from "../types";
import { Button, Card, EmptyState, Loading } from "./ui";

/** Renders children with the active case, or asks the investigator to choose one. */
export function CaseGate({ children }: { children: (c: Case) => React.ReactNode }) {
  const caseId = useApp((s) => s.caseId);
  const setCaseId = useApp((s) => s.setCaseId);
  const { data, loading, error } = useQuery(() => (caseId ? api.caseGet(caseId) : Promise.resolve(null)), [caseId]);
  const { data: cases } = useQuery(() => api.caseList({ sort: "updated" }), [], { enabled: !caseId });
  if (caseId && loading && !data) return <Loading />;
  if (caseId && data && !error) return <>{children(data)}</>;
  return (
    <Card>
      <EmptyState
        icon={<Briefcase className="size-5" />}
        title="Select a case to continue"
        description="This module works within a single case. Choose an existing case or create a new one."
        action={
          <div className="flex flex-col items-center gap-3">
            <div className="flex flex-wrap justify-center gap-2 max-w-xl">
              {(cases ?? []).slice(0, 8).map((c) => (
                <Button key={c.id} size="sm" variant="outline" onClick={() => setCaseId(c.id)}>
                  <span className="mono text-[10px] text-muted">{c.id}</span> {c.title}
                </Button>
              ))}
            </div>
            <Link to="/cases?new=1">
              <Button variant="primary">New case</Button>
            </Link>
          </div>
        }
      />
    </Card>
  );
}
