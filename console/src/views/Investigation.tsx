import type { InvestigationDetail } from "../api";
import { Heading, Open, RequireApprover, Status, type View } from "../parts";
import { Fields, T } from "../safeText";
import type { Session } from "../session";
import { useLoad } from "../useLoad";
import { DecidePanel } from "./DecidePanel";

export function InvestigationPage(props: {
  session: Session;
  role: string;
  id: string;
  go: (view: View) => void;
}) {
  const { data, error, loading, reload } = useLoad<InvestigationDetail>(
    props.session,
    `investigations/${encodeURIComponent(props.id)}`,
  );
  return (
    <section>
      <Heading title="Investigation" onReload={reload} />
      <Status error={error} loading={loading} />
      {data !== null && (
        <>
          <p>
            <Open
              label="Back to the incident"
              onClick={() => {
                props.go({ name: "incident", id: data.incident_id });
              }}
            />
          </p>
          <Fields
            value={{
              action: data.recommended_action,
              target: data.target,
              "can be approved": data.approvable,
              state: data.reason_code,
              severity: data.incident_severity,
              prompt: data.prompt_version,
              created: data.created_at,
            }}
          />
          <h3>Report</h3>
          <p className="note">
            <T value={data.notice} />
          </p>
          <article className="untrusted">
            {data.report === null ? (
              <p>The model&apos;s reply was rejected.</p>
            ) : (
              <Fields value={data.report} />
            )}
          </article>
          <h3>Decisions</h3>
          {data.history.length === 0 && <p>None.</p>}
          <ul>
            {data.history.map((entry) => (
              <li key={`${entry.kind}-${entry.at}`}>
                <T value={entry.kind} /> by <T value={entry.operator} /> (
                <T value={entry.operator_role} />) at <T value={entry.at} />
                {entry.reason !== null && (
                  <>
                    : <T value={entry.reason} />
                  </>
                )}
              </li>
            ))}
          </ul>
          <RequireApprover role={props.role}>
            <DecidePanel view={data} />
          </RequireApprover>
        </>
      )}
    </section>
  );
}
