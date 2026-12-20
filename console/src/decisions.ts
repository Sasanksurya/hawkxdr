/**
 * Approve, deny and execute, one investigation at a time.
 *
 * The approval token is kept only in a private field here: not in React state, the page, storage,
 * the URL or any message. It leaves once, in the body of execute. No `POST` is retried after an
 * answer that leaves the outcome unknown, and one investigation has at most one request in flight,
 * whichever screen asks.
 */

import { messageOf, type ExecutionDetail } from "./api";
import type { Posted } from "./session";

/** The life the console asks for: long enough to confirm, short if the page is lost. */
export const APPROVAL_TTL_SECONDS = 120;

const ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export type Busy = "approve" | "deny" | "execute" | "check";

/** An approval this page can execute. The token is not part of it. */
export interface Held {
  approvalId: string;
  action: string;
  targetId: string;
  targetName: string | null;
  /** When it stops working, on this computer's clock. */
  expiresAt: number;
  /** Execute was sent and has not been refused: it may have run. */
  sent: boolean;
}

export interface Desk {
  busy: Busy | null;
  held: Held | null;
  /** Until when an approval this page cannot use still blocks a new one. */
  blockedUntil: number | null;
  notice: { tone: "error" | "info"; text: string } | null;
  result: ExecutionDetail | null;
  /** Grows when the server's state moved: what is on screen must be read and reviewed again. */
  revision: number;
}

const EMPTY: Desk = {
  busy: null,
  held: null,
  blockedUntil: null,
  notice: null,
  result: null,
  revision: 0,
};

export interface Approval {
  investigationHash: string;
  targetId: string | null;
  targetName: string | null;
  reason: string;
}

const UNKNOWN =
  "The result is unknown: the request may or may not have been carried out. Check the state " +
  "before doing anything else.";
const EXPIRED = "This approval expired before it was executed. Approve again, or deny.";
const OUT_OF_DATE = "What you reviewed is out of date: ";
const AGAIN = " Read it again before deciding.";

// Fixed text for the server's closed codes. A code only picks a line; it is never shown.
const BY_CODE = new Map<string, string>([
  ["investigation_changed", `${OUT_OF_DATE}the investigation changed.${AGAIN}`],
  ["target_changed", `${OUT_OF_DATE}the target changed.${AGAIN}`],
  ["stale_severity", `${OUT_OF_DATE}the incident's severity changed.${AGAIN}`],
  ["stale_prompt", `${OUT_OF_DATE}the investigator's prompt changed. Investigate again.`],
  ["no_longer_fits", `${OUT_OF_DATE}the action no longer fits the incident.${AGAIN}`],
  ["target_not_a_candidate", `${OUT_OF_DATE}that target is no longer a choice.${AGAIN}`],
  ["incident_resolved", "The incident is resolved, so nothing can be run for it."],
  ["denied", "Already denied. A denial is final."],
  ["already_executed", "Already executed."],
  ["approval_active", "An approval is already live, and this page does not hold its token."],
  ["refused", "This approval can no longer be used: it expired, was revoked or was already used."],
  ["same_operator", "This server requires a different operator to execute than the approver."],
  ["investigation_rejected", "This investigation cannot be approved."],
  ["not_executable", "This action is never executed."],
  ["no_candidates", "There is no API key left to choose."],
  ["target_required", "Choose a target first."],
  ["reason_invalid", "The reason is too long or has characters that are not allowed."],
]);

/** Refusals of execute after which this approval is of no further use. */
const SPENT = new Set([
  "refused",
  "same_operator",
  "target_changed",
  "stale_severity",
  "stale_prompt",
  "incident_resolved",
  "investigation_rejected",
  "not_executable",
]);
/** Of those, the ones after which the server holds no live approval either. */
const GONE = new Set(["refused"]);

export function failureMessage(failure: number | "unknown", code: string | null): string {
  if (failure === "unknown") return UNKNOWN;
  const known = code === null ? undefined : BY_CODE.get(code);
  if (known !== undefined) return known;
  if (failure === 403) return "You are not allowed to do this.";
  if (failure === 404) return "Not found. It may have been removed.";
  if (failure === 429) return "Too many decisions. Wait a minute, then try again.";
  return "The request was refused. Nothing was done.";
}

interface Issued {
  approval_id: string;
  approval_token: string;
  expires_at: string;
  action: string;
  target: { id: string };
}

function isIssued(body: unknown): body is Issued {
  const value = body as Partial<Issued> | null;
  return (
    typeof value?.approval_id === "string" &&
    ID.test(value.approval_id) &&
    typeof value.approval_token === "string" &&
    typeof value.expires_at === "string" &&
    !Number.isNaN(Date.parse(value.expires_at)) &&
    typeof value.action === "string" &&
    typeof value.target?.id === "string"
  );
}

function isFinal(result: ExecutionDetail): boolean {
  return result.verify.state !== "pending" && result.alert.state !== "pending";
}

export class Decisions {
  readonly #tokens = new Map<string, string>();
  readonly #desks = new Map<string, Desk>();
  readonly #timers = new Map<string, ReturnType<typeof setTimeout>>();
  readonly #listeners = new Set<() => void>();
  readonly #post: (path: string, body: Record<string, unknown>) => Promise<Posted>;
  readonly #get: (path: string) => Promise<unknown>;
  #closed = false;

  constructor(
    post: (path: string, body: Record<string, unknown>) => Promise<Posted>,
    get: (path: string) => Promise<unknown>,
  ) {
    this.#post = post;
    this.#get = get;
  }

  readonly subscribe = (listener: () => void): (() => void) => {
    this.#listeners.add(listener);
    return () => {
      this.#listeners.delete(listener);
    };
  };

  desk(id: string): Desk {
    return this.#desks.get(id) ?? EMPTY;
  }

  /** Forget every token and result: the session is over. */
  clear(): void {
    this.#closed = true;
    this.#tokens.clear();
    this.#desks.clear();
    for (const timer of this.#timers.values()) clearTimeout(timer);
    this.#timers.clear();
  }

  async approve(id: string, approval: Approval): Promise<void> {
    if (!ID.test(id) || !this.#start(id, "approve")) return;
    const request: Record<string, unknown> = {
      investigation_hash: approval.investigationHash,
      ...(approval.targetId === null ? {} : { target_id: approval.targetId }),
      ...(approval.reason === "" ? {} : { reason: approval.reason }),
    };
    const path = `investigations/${id}/approve`;
    let posted = await this.#post(path, { ...request, ttl_seconds: APPROVAL_TTL_SECONDS });
    let longest = APPROVAL_TTL_SECONDS * 1000;
    if (!posted.ok && posted.failure === 422 && posted.code === "ttl_out_of_range") {
      // The one second send: the server refused the short life before doing anything, so its
      // own default is asked for instead.
      posted = await this.#post(path, request);
      longest = Number.POSITIVE_INFINITY;
    }
    if (this.#closed) return;
    if (!posted.ok) {
      this.#refused(id, posted);
      return;
    }
    const issued = posted.body;
    if (!isIssued(issued)) {
      this.#update(id, { busy: null, notice: { tone: "error", text: UNKNOWN } });
      return;
    }
    // The Date header has whole seconds only, so the life is capped at what was asked for.
    const left = Date.parse(issued.expires_at) - (posted.serverNow ?? Date.now());
    const life = Math.min(Math.max(left, 0), longest);
    this.#tokens.set(id, issued.approval_token);
    this.#update(id, {
      busy: null,
      held: {
        approvalId: issued.approval_id,
        action: issued.action,
        targetId: issued.target.id,
        targetName: approval.targetName,
        expiresAt: Date.now() + life,
        sent: false,
      },
      blockedUntil: null,
      notice: { tone: "info", text: "Approved. Nothing has run yet." },
    });
    this.#timers.set(
      id,
      setTimeout(() => {
        this.expire(id);
      }, life),
    );
  }

  async deny(id: string, reason: string): Promise<void> {
    if (!ID.test(id) || !this.#start(id, "deny")) return;
    const posted = await this.#post(`investigations/${id}/deny`, reason === "" ? {} : { reason });
    if (this.#closed) return;
    if (!posted.ok) {
      this.#refused(id, posted);
      return;
    }
    this.#drop(id);
    this.#update(id, {
      busy: null,
      held: null,
      blockedUntil: null,
      notice: { tone: "info", text: "Denied. This is final." },
      revision: this.desk(id).revision + 1,
    });
  }

  async execute(id: string): Promise<void> {
    const held = this.desk(id).held;
    const token = this.#tokens.get(id);
    if (held === null || token === undefined) return;
    if (!held.sent && Date.now() >= held.expiresAt) {
      this.expire(id);
      return;
    }
    if (!this.#start(id, "execute")) return;
    this.#update(id, { held: { ...held, sent: true } });
    const posted = await this.#post(`approvals/${held.approvalId}/execute`, {
      approval_token: token,
    });
    if (this.#closed) return;
    if (posted.ok) {
      this.#ran(id, posted.body as ExecutionDetail);
      return;
    }
    const { failure, code } = posted;
    const notice = { tone: "error", text: failureMessage(failure, code) } as const;
    if (failure === "unknown") {
      this.#update(id, { busy: null, notice });
    } else if (failure === 404 || (code !== null && SPENT.has(code))) {
      this.#drop(id);
      const blockedUntil = code !== null && GONE.has(code) ? null : held.expiresAt;
      this.#update(id, {
        busy: null,
        held: null,
        blockedUntil,
        notice,
        revision: this.desk(id).revision + 1,
      });
      if (blockedUntil !== null) this.#unblockAt(id, blockedUntil);
    } else {
      // Refused without being tried, such as a rate limit: the approval is as it was.
      this.#update(id, { busy: null, held, notice });
    }
  }

  /** Read what the server recorded for the approval, without sending anything. */
  async check(id: string): Promise<void> {
    const held = this.desk(id).held;
    if (held === null || !this.#start(id, "check")) return;
    try {
      const result = (await this.#get(`approvals/${held.approvalId}/execution`)) as ExecutionDetail;
      if (!this.#closed) this.#ran(id, result);
    } catch (error) {
      if (this.#closed) return;
      const none = (error as { failure?: unknown }).failure === 404;
      this.#update(id, {
        busy: null,
        notice: none
          ? { tone: "info", text: "No execution is recorded. The action runs at most once." }
          : { tone: "error", text: messageOf(error) },
      });
    }
  }

  /** Drop an approval that ran out before it was sent. */
  expire(id: string): void {
    const desk = this.desk(id);
    if (desk.held === null || desk.held.sent) return;
    this.#drop(id);
    this.#update(id, {
      held: null,
      notice: { tone: "error", text: EXPIRED },
      revision: desk.revision + 1,
    });
  }

  /** When the spent approval runs out, a new one can be made: read the state again then. */
  #unblockAt(id: string, at: number): void {
    this.#timers.set(
      id,
      setTimeout(
        () => {
          this.#update(id, { blockedUntil: null, revision: this.desk(id).revision + 1 });
        },
        Math.max(at - Date.now(), 0),
      ),
    );
  }

  #ran(id: string, result: ExecutionDetail): void {
    const held = this.desk(id).held;
    if (isFinal(result)) this.#drop(id);
    // While verify or alert is pending the token is kept: only execute can finish them.
    this.#update(id, {
      busy: null,
      held: isFinal(result) ? null : held,
      result,
      blockedUntil: null,
      notice: null,
    });
  }

  #refused(id: string, posted: Posted & { ok: false }): void {
    const desk = this.desk(id);
    const moved = posted.code !== null && BY_CODE.has(posted.code) && posted.failure === 409;
    this.#update(id, {
      busy: null,
      notice: { tone: "error", text: failureMessage(posted.failure, posted.code) },
      revision: desk.revision + (moved || posted.code === "target_not_a_candidate" ? 1 : 0),
    });
  }

  #start(id: string, busy: Busy): boolean {
    if (this.#closed || this.desk(id).busy !== null) return false;
    this.#update(id, { busy, notice: null });
    return true;
  }

  #drop(id: string): void {
    this.#tokens.delete(id);
    clearTimeout(this.#timers.get(id));
    this.#timers.delete(id);
  }

  #update(id: string, changes: Partial<Desk>): void {
    this.#desks.set(id, { ...this.desk(id), ...changes });
    for (const listener of this.#listeners) listener();
  }
}
