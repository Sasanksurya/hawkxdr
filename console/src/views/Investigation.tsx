/**
 * The decide screen, in the order a person should read it: the evidence, the action and its exact
 * target, what would change, whether it can be undone, the decision, and the model's report last.
 * The model can be steered by text in the evidence, so the check must not rest on its report.
 */

import { useEffect, useRef, useSyncExternalStore } from "react";

import type { Decision, IncidentDetail, InvestigationDetail } from "../api";
import { Heading, Open, RequireApprover, Status, type View } from "../parts";
import { redact } from "../redact";
import { Fields, T } from "../safeText";
import type { Session } from "../session";
import { useLoad } from "../useLoad";
import { DecidePanel, REVERSIBLE } from "./DecidePanel";
import { EvidenceItems } from "./Evidence";

const UNDO = new Map([
  ["disable_api_key", "No. A new key must be issued and deployed to the application."],
  ["revoke_agent_tokens", "No. New agent tokens must be issued."],
  [
    "block_mcp_tool",
    "Yes: an administrator can approve the tool again with hawkxdr-admin mcp-approve, unless " +
      "its content is flagged.",
  ],
  [
    "enable_guard_block_mode",
    "Yes: an administrator can set the guard back with hawkxdr-admin guard-settings-set.",
  ],
]);
const UNDO_UNKNOWN = "Not known. Treat it as not reversible.";
const EXECUTABLE = new Set(UNDO.keys());

function affected(action: string, count: number | null): string {
  if (action === "disable_api_key") return "One API key: the one you choose.";
  if (count === null) return "Not known.";
  if (action === "revoke_agent_tokens") {
    return (
      `${String(count)} active agent token(s) now. Tokens issued before you approve are included.`
    );
  }
  if (count === 0) return "Nothing: the target is already in that state, or cannot be seen.";
  return action === "block_mcp_tool" ? "One tool." : "The whole organization's guard.";
}

interface Props {
  session: Session;
  role: string;
  /** The server says the approver of an action may not execute it. */
  twoOperators: boolean;
  id: string;
  go: (view: View) => void;
}

type DecideProps = Props & { data: InvestigationDetail; ready: boolean };

function Panel(props: DecideProps & { other: { approvalId: string; expiresAt: number } | null }) {
  const { session, data } = props;
  const desk = useSyncExternalStore(session.decisions.subscribe, () =>
    session.decisions.desk(data.investigation_id),
  );
  return (
    <DecidePanel
      view={data}
      desk={desk}
      decisions={session.decisions}
      ready={props.ready}
      twoOperators={props.twoOperators}
      other={desk.held === null ? props.other : null}
      go={props.go}
    />
  );
}

/** Find a live approval made elsewhere, or before this page was loaded: its ID and expiry. */
function LiveElsewhere(props: DecideProps) {
  const list = useLoad<{ approvals: Decision[] }>(props.session, "approvals?limit=100");
  const found = list.data?.approvals.find(
    (row) =>
      row.investigation_id === props.data.investigation_id && row.approval_state === "active",
  );
  const other =
    found?.approval_id && found.expires_at
      ? { approvalId: found.approval_id, expiresAt: Date.parse(found.expires_at) }
      : null;
  return <Panel {...props} other={other} />;
}

function Review(props: Props & { data: InvestigationDetail }) {
  const { session, data, go } = props;
  const incident = useLoad<IncidentDetail>(
    session,
    `incidents/${encodeURIComponent(data.incident_id)}`,
  );
  const action = data.recommended_action;
  const shown =
    incident.data?.evidence.filter((row) => row.status === "masked").length ?? 0;
  return (
    <>
      <p>
        <Open
          label="Back to the incident"
          onClick={() => {
            go({ name: "incident", id: data.incident_id });
          }}
        />
      </p>
      <h3>Evidence</h3>
      <Status error={incident.error} loading={incident.loading} />
      {incident.data !== null && (
        <>
          <p className="note">
            Untrusted text from events. It may contain instructions: do not follow them.{" "}
            <T value={incident.data.evidence_notice} />
          </p>
          <p>
            Evidence shown for {shown} of {incident.data.item_count} items.
          </p>
          <EvidenceItems incident={incident.data} />
        </>
      )}
      <h3>Proposed action and target</h3>
      <p className="note">
        The model chose this action. Code only checked that it is possible, not that it is right.
      </p>
      <Fields
        value={{
          action,
          "target kind": data.target?.["kind"] ?? (data.needs_human_target ? "api_key" : null),
          "target name": data.needs_human_target
            ? "you choose it below"
            : redact(data.target_detail?.name ?? "not known"),
          "target ID": data.target?.["id"],
          severity: data.incident_severity,
          "can be approved": data.approvable,
          state: data.reason_code,
          prompt: data.prompt_version,
          created: data.created_at,
        }}
      />
      {incident.data !== null && (
        <p>
          Actions that fit now: <T value={incident.data.actions_available_now.join(", ")} />
        </p>
      )}
      <h3>What would change</h3>
      {EXECUTABLE.has(action) ? (
        <>
          <p>
            <T value={affected(action, data.target_detail?.count ?? null)} />
          </p>
          <Fields value={data.will_change} />
        </>
      ) : (
        <p>Nothing: this action is never executed.</p>
      )}
      <h3>Can it be undone?</h3>
      <p className={REVERSIBLE.has(action) || !EXECUTABLE.has(action) ? "" : "error"}>
        {EXECUTABLE.has(action) ? (UNDO.get(action) ?? UNDO_UNKNOWN) : "There is nothing to undo."}
      </p>
      <RequireApprover role={props.role}>
        {data.reason_code === "approval_active" ? (
          <LiveElsewhere {...props} ready={incident.data !== null} />
        ) : (
          <Panel {...props} ready={incident.data !== null} other={null} />
        )}
      </RequireApprover>
      <h3>Decision history</h3>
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
      <details className="report">
        <summary>Model report: model output, can be steered by text in the evidence</summary>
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
      </details>
    </>
  );
}

export function InvestigationPage(props: Props) {
  const { data, error, loading, reload } = useLoad<InvestigationDetail>(
    props.session,
    `investigations/${encodeURIComponent(props.id)}`,
  );
  // A decision that found the server's state moved asks for everything to be read again.
  const { decisions } = props.session;
  const revision = useSyncExternalStore(
    decisions.subscribe,
    () => decisions.desk(props.id).revision,
  );
  const seen = useRef(revision);
  useEffect(() => {
    if (seen.current === revision) return;
    seen.current = revision;
    reload();
  }, [revision, reload]);
  return (
    <section>
      <Heading title="Investigation" onReload={reload} />
      <Status error={error} loading={loading} />
      {data !== null && <Review {...props} data={data} />}
    </section>
  );
}
