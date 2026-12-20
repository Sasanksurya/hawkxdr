/**
 * What an approver would run, since deciding is not part of this console. It builds commands from
 * two values it checks itself (an ID and a hash). The CLI takes its token from the environment,
 * so no command here holds one, and nothing shaped like a token is ever printed.
 */

import type { InvestigationView } from "../api";
import { Fields, T } from "../safeText";

const ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HASH = /^[0-9a-f]{64}$/;
const TOKEN_SHAPED = /hx[a-z]_[A-Za-z0-9_-]{6,}/gi;
const DECIDED = new Set(["denied", "already_executed", "not_executable"]);

function redact(text: string): string {
  return text.replace(TOKEN_SHAPED, "[token removed]");
}

export function commands(view: InvestigationView): string[] {
  const { investigation_id: id, investigation_hash: hash } = view;
  if (!ID.test(id) || !HASH.test(hash) || DECIDED.has(view.reason_code)) return [];
  const approve = view.needs_human_target
    ? `hawkxdr-operator approve ${id} --investigation-hash ${hash} --target-id <CANDIDATE_ID>`
    : `hawkxdr-operator approve ${id} --investigation-hash ${hash}`;
  return [
    `hawkxdr-operator show ${id}`,
    ...(view.approvable ? [approve] : []),
    `hawkxdr-operator deny ${id}`,
  ];
}

export function DecidePanel({ view }: { view: InvestigationView }) {
  const lines = commands(view);
  return (
    <aside className="decide" aria-label="Decide">
      <h3>Decide</h3>
      <p className="note">
        This console is read-only. Approve or deny with the operator CLI, after reading the report.
      </p>
      <p>
        State: <T value={view.reason_code} />
      </p>
      {Object.keys(view.will_change).length > 0 && (
        <>
          <h4>Approving and executing would change</h4>
          <Fields value={view.will_change} />
        </>
      )}
      {view.candidates.length > 0 && (
        <>
          <h4>Candidate targets (choose one)</h4>
          <ul>
            {view.candidates.map((item) => (
              <li key={item.id}>
                <code>
                  <T value={redact(item.id)} />
                </code>{" "}
                <T value={redact(item.label)} />
              </li>
            ))}
          </ul>
        </>
      )}
      {lines.length > 0 && <pre>{lines.join("\n")}</pre>}
    </aside>
  );
}
