/** The shapes of the operator API's answers. Every string in them is untrusted text. */

export interface Me {
  operator_id: string;
  org_id: string;
  name: string;
  role: string;
  token_expires_at: string;
  token_expires_in_seconds: number;
  /** Absent counts as true: then this console offers no approval. */
  execute_requires_different_operator?: boolean;
}

export interface Incident {
  id: string;
  app_id: string | null;
  rule_id: string;
  correlation_key: string;
  title: string;
  severity: string;
  status: string;
  first_seen: string;
  last_seen: string;
  item_count: number;
  tags: string[];
  acknowledged_by: string | null;
  resolved_by: string | null;
  evidence_status: string;
}

export interface IncidentDetail extends Incident {
  evidence_notice: string;
  items_truncated: boolean;
  items: { item_id: string; item_type: string; label: string; seen_at: string }[];
  evidence: {
    item_id: string;
    status: string;
    masked: Record<string, unknown>;
    untrusted_fields: Record<string, unknown>;
  }[];
  investigations: {
    investigation_id: string;
    recommended_action: string;
    model_action: string | null;
    status: string;
    result_code: string;
    incident_severity: string;
    created_at: string;
  }[];
  actions_available_now: string[];
}

export interface InvestigationView {
  investigation_id: string;
  incident_id: string;
  recommended_action: string;
  target: Record<string, unknown> | null;
  needs_human_target: boolean;
  candidates: { kind: string; id: string; label: string }[];
  approvable: boolean;
  reason_code: string;
  incident_severity: string;
  prompt_version: string;
  investigation_hash: string;
  created_at: string;
  will_change: Record<string, unknown>;
}

export interface InvestigationDetail extends InvestigationView {
  notice: string;
  report: Record<string, unknown> | null;
  /** The stored target's name and how many things acting on it would change now. */
  target_detail: { name: string | null; count: number } | null;
  history: {
    kind: string;
    operator: string;
    operator_role: string;
    at: string;
    reason: string | null;
  }[];
}

export interface Decision {
  record_id: string;
  decision: string;
  investigation_id: string;
  approval_id: string | null;
  action: string;
  operator: string;
  operator_role: string;
  reason: string | null;
  at: string;
  approval_state: string | null;
  expires_at: string | null;
}

export interface ExecutionRow {
  execution_id: string;
  approval_id: string;
  investigation_id: string;
  action: string;
  outcome: string;
  verify_state: string;
  alert_state: string;
  executed_at: string;
}

export interface ExecutionDetail {
  approval_id: string;
  execution_id: string;
  investigation_id: string;
  incident_id: string;
  action: string;
  target: Record<string, unknown>;
  outcome: string;
  result: Record<string, unknown>;
  will_change: Record<string, unknown>;
  executed_by: { name: string; role: string } | null;
  executed_at: string;
  verify: { state: string; outcome: string | null; detail: unknown; at: string | null };
  alert: { state: string; outcome: string | null; detail: unknown };
  /** Set by execute only: this approval had already run, and this is that first result. */
  replayed?: boolean;
}

export interface Finding {
  kind: string;
  seq: number | null;
  record_id: string | null;
}

export interface AuditStatus {
  notice: string;
  checked: boolean;
  checked_at: string;
  reason?: string;
  max_records?: number;
  ok?: boolean;
  records?: number;
  chain_length?: number;
  head_seq?: number | null;
  head_hash?: string | null;
  first_break?: Finding | null;
  findings?: Finding[];
  more_findings?: number;
}

export type ApiFailure = number | "network" | "redirect" | "unreadable";

// Closed messages: nothing a server sent is ever put into one.
const MESSAGES: Record<string, string> = {
  "401": "Your session is not valid. Sign in again.",
  "403": "You are not allowed to do this.",
  "404": "Not found.",
  "422": "The request was not accepted.",
  "429": "Too many requests. Wait a minute and try again.",
  network: "The service could not be reached.",
  redirect: "The service answered with a redirect, which is not followed.",
  unreadable: "The service's answer could not be read.",
};

export class ApiError extends Error {
  readonly failure: ApiFailure;

  constructor(failure: ApiFailure) {
    super(MESSAGES[String(failure)] ?? "The service is unavailable.");
    this.name = "ApiError";
    this.failure = failure;
  }
}

export function messageOf(error: unknown): string {
  return error instanceof ApiError ? error.message : "Something went wrong.";
}
