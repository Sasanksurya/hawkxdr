/**
 * Approve, deny and execute, for approvers. The server decides what is allowed; this panel only
 * asks, and never holds a token itself. The CLI commands below it are built from values checked
 * here (IDs and a hash); the CLI takes its tokens from the environment, so no command holds one.
 */

import { useEffect, useState } from "react";

import type { InvestigationDetail, InvestigationView } from "../api";
import type { Decisions, Desk, Held } from "../decisions";
import type { View } from "../parts";
import { redact } from "../redact";
import { T } from "../safeText";

const ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HASH = /^[0-9a-f]{64}$/;
const DECIDED = new Set(["denied", "already_executed", "not_executable"]);
/** Actions an administrator can reverse. Anything else needs the target typed. */
export const REVERSIBLE = new Set(["block_mcp_tool", "enable_guard_block_mode"]);
const MAX_REASON = 500;
const NOT_PLAIN = /[\p{Cc}\p{Cf}\p{Cs}\p{Co}]/u;
const TYPED_CHARS = 8;

/**
 * The CLI commands for this investigation. With `twoOperators`, the server refuses an execution
 * by the approver, so approve and execute are given as two people's commands.
 */
export function commands(
  view: InvestigationView,
  twoOperators = false,
  approvalId: string | null = null,
): string[] {
  const { investigation_id: id, investigation_hash: hash } = view;
  if (!ID.test(id) || !HASH.test(hash) || DECIDED.has(view.reason_code)) return [];
  const approve = view.needs_human_target
    ? `hawkxdr-operator approve ${id} --investigation-hash ${hash} --target-id <CANDIDATE_ID>`
    : `hawkxdr-operator approve ${id} --investigation-hash ${hash}`;
  const known = approvalId !== null && ID.test(approvalId) ? approvalId : null;
  const execute =
    `hawkxdr-operator execute ${known ?? "<APPROVAL_ID>"} ` +
    "--approval-token-env HAWKXDR_APPROVAL_TOKEN";
  return [
    `hawkxdr-operator show ${id}`,
    ...(view.approvable ? (twoOperators ? ["# First operator:", approve] : [approve]) : []),
    ...(twoOperators && (view.approvable || known !== null)
      ? ["# Second operator, with the approval token the first one was given:", execute]
      : []),
    `hawkxdr-operator deny ${id}`,
  ];
}

function useNow(): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = setInterval(() => {
      setNow(Date.now());
    }, 1000);
    return () => {
      clearInterval(timer);
    };
  }, []);
  return now;
}

function clockTime(at: number): string {
  return new Date(at).toLocaleTimeString();
}

function Countdown({ until }: { until: number }) {
  const left = Math.max(Math.ceil((until - useNow()) / 1000), 0);
  if (left === 0) return <span className="error">The approval has expired.</span>;
  const seconds = String(left % 60).padStart(2, "0");
  return (
    <span>
      Approval expires in {Math.floor(left / 60)}:{seconds}
    </span>
  );
}

function Execute({ held, desk, onRun, onCheck }: ExecuteProps) {
  const [typed, setTyped] = useState("");
  const [armed, setArmed] = useState(false);
  const busy = desk.busy !== null;
  const irreversible = !REVERSIBLE.has(held.action);
  const expected = held.targetId.slice(-TYPED_CHARS);
  const label = desk.busy === "execute" ? "Executing…" : "Execute";
  return (
    <div className="execute">
      <h4>Execute</h4>
      <p>
        Target: <T value={redact(held.targetName ?? "no name")} />{" "}
        <code>
          <T value={redact(held.targetId)} />
        </code>
      </p>
      <p role="timer">
        <Countdown until={held.expiresAt} />
      </p>
      {held.sent && desk.busy === null && (
        <>
          <p className="note">
            Execute was sent and its result is not known. Sending it again runs the action at most
            once.
          </p>
          <button type="button" onClick={onCheck}>
            Check state
          </button>
        </>
      )}
      {irreversible ? (
        <>
          <p className="error">This cannot be undone.</p>
          <label>
            Type the last {TYPED_CHARS} characters of the target ID to confirm{" "}
            <input
              type="text"
              value={typed}
              autoComplete="off"
              spellCheck={false}
              maxLength={TYPED_CHARS}
              onChange={(event) => {
                setTyped(event.target.value);
              }}
            />
          </label>
          <button type="button" disabled={busy || typed !== expected} onClick={onRun}>
            {label}
          </button>
        </>
      ) : armed ? (
        // A double click on Execute must neither confirm nor cancel: both ignore the second half
        // of one, and Cancel comes first, where the first half landed.
        <div className="buttons">
          <button
            type="button"
            key="cancel"
            disabled={busy}
            onClick={(event) => {
              if (event.detail <= 1) setArmed(false);
            }}
          >
            Cancel
          </button>
          <button
            type="button"
            key="confirm"
            disabled={busy}
            onClick={(event) => {
              if (event.detail <= 1) onRun();
            }}
          >
            {desk.busy === "execute" ? "Executing…" : "Confirm execute"}
          </button>
        </div>
      ) : (
        <button
          type="button"
          key="arm"
          disabled={busy}
          onClick={() => {
            setArmed(true);
          }}
        >
          {label}
        </button>
      )}
    </div>
  );
}

interface ExecuteProps {
  held: Held;
  desk: Desk;
  onRun: () => void;
  onCheck: () => void;
}

function Result({ desk, onFinish, go }: ResultProps) {
  const result = desk.result;
  if (result === null) return null;
  const { verify, alert } = result;
  const unfinished = verify.state === "pending" || alert.state === "pending";
  return (
    <div className="result">
      <h4>Result</h4>
      {result.replayed === true && (
        <p className="note">This approval had already been executed. This is that first result.</p>
      )}
      <p>
        Outcome: <T value={result.outcome} />
      </p>
      {verify.state === "verify_passed" && (
        <p>Verified: the action holds where it is enforced.</p>
      )}
      {verify.state === "verify_failed" && (
        <p className="error" role="alert">
          Verification FAILED (<T value={verify.outcome} />
          ). The action may not be in force.
        </p>
      )}
      {verify.state === "pending" && <p className="error">Not verified yet.</p>}
      {alert.state === "alert_sent" && <p>An alert about the failure was sent.</p>}
      {alert.state === "alert_failed" && (
        <p className="error">
          NO alert was delivered (<T value={alert.outcome} />
          ). Tell someone yourself.
        </p>
      )}
      {alert.state === "pending" && <p className="error">The alert has not been sent yet.</p>}
      {unfinished &&
        (desk.held === null ? (
          <p className="note">This page no longer holds the approval token.</p>
        ) : (
          <button type="button" disabled={desk.busy !== null} onClick={onFinish}>
            Finish verification
          </button>
        ))}
      <button
        type="button"
        className="link"
        onClick={() => {
          go({ name: "execution", approvalId: result.approval_id });
        }}
      >
        Open the execution
      </button>
    </div>
  );
}

interface ResultProps {
  desk: Desk;
  onFinish: () => void;
  go: (view: View) => void;
}

export function DecidePanel(props: {
  view: InvestigationDetail;
  desk: Desk;
  decisions: Decisions;
  /** The evidence is on screen. Nothing can be decided before it is. */
  ready: boolean;
  twoOperators: boolean;
  /** A live approval this page does not hold, if one was found. */
  other: { approvalId: string; expiresAt: number } | null;
  go: (view: View) => void;
}) {
  const { view, desk, decisions, ready, twoOperators, other, go } = props;
  const id = view.investigation_id;
  const [targetId, setTargetId] = useState<string | null>(null);
  const [reason, setReason] = useState("");
  const text = reason.trim();
  const badReason = Array.from(text).length > MAX_REASON || NOT_PLAIN.test(text);
  const busy = desk.busy !== null;
  const open = desk.result === null && !DECIDED.has(view.reason_code);
  const choice = view.candidates.find((item) => item.id === targetId) ?? null;
  const lines = commands(view, twoOperators, other?.approvalId ?? null);
  const mayApprove =
    open && !twoOperators && view.approvable && desk.held === null && desk.blockedUntil === null;
  const run = () => {
    void decisions.execute(id);
  };
  return (
    <aside className="decide" aria-label="Decide">
      <h3>Decide</h3>
      <p>
        State: <T value={view.reason_code} />
      </p>
      {twoOperators && open && (
        <p className="note">
          This server requires a different operator to execute than the one who approves. An
          approval made here could never be used, so this console only denies. Approve and execute
          with the CLI, as two operators.
        </p>
      )}
      {desk.held === null && (desk.blockedUntil !== null || other !== null) && open && (
        <p className="note">
          A live approval that this page cannot use blocks a new one until{" "}
          {clockTime(desk.blockedUntil ?? other?.expiresAt ?? 0)}. Wait, or deny (final).
        </p>
      )}
      {view.candidates.length > 0 && (
        <fieldset disabled={busy || !mayApprove}>
          <legend>Target (choose one)</legend>
          {view.candidates.map((item) => (
            <label key={item.id}>
              <input
                type="radio"
                name="target"
                checked={targetId === item.id}
                onChange={() => {
                  setTargetId(item.id);
                }}
              />
              <code>
                <T value={redact(item.id)} />
              </code>{" "}
              <T value={redact(item.label)} />
            </label>
          ))}
        </fieldset>
      )}
      {open && (
        <>
          <label>
            Reason (optional){" "}
            <input
              type="text"
              value={reason}
              autoComplete="off"
              maxLength={MAX_REASON}
              onChange={(event) => {
                setReason(event.target.value);
              }}
            />
          </label>
          {badReason && (
            <p className="error">
              The reason is too long or has characters that are not allowed.
            </p>
          )}
          <div className="buttons">
            {mayApprove && (
              <button
                type="button"
                disabled={!ready || busy || badReason || (view.needs_human_target && !choice)}
                onClick={() => {
                  void decisions.approve(id, {
                    investigationHash: view.investigation_hash,
                    targetId: view.needs_human_target ? targetId : null,
                    targetName: choice?.label ?? view.target_detail?.name ?? null,
                    reason: text,
                  });
                }}
              >
                {desk.busy === "approve" ? "Approving…" : "Approve"}
              </button>
            )}
            <button
              type="button"
              className="deny"
              disabled={!ready || busy || badReason}
              onClick={() => {
                void decisions.deny(id, text);
              }}
            >
              {desk.busy === "deny" ? "Denying…" : "Deny (final)"}
            </button>
          </div>
          {mayApprove && (
            <p className="note">Approving does not run anything. Execution is a second step.</p>
          )}
        </>
      )}
      {desk.notice !== null && (
        <p
          className={desk.notice.tone === "error" ? "error" : "note"}
          role={desk.notice.tone === "error" ? "alert" : "status"}
        >
          {desk.notice.text}
        </p>
      )}
      {desk.held !== null && desk.result === null && (
        <Execute
          key={desk.held.approvalId}
          held={desk.held}
          desk={desk}
          onRun={run}
          onCheck={() => {
            void decisions.check(id);
          }}
        />
      )}
      <Result desk={desk} onFinish={run} go={go} />
      {lines.length > 0 && (
        <details open={twoOperators}>
          <summary>Operator CLI commands</summary>
          <pre>{lines.join("\n")}</pre>
        </details>
      )}
    </aside>
  );
}
