/** Test helpers. Every value here is synthetic. */

import { act, fireEvent, screen } from "@testing-library/react";
import { vi } from "vitest";

/** Shaped like an operator token and built here, so no token-shaped text is in any file. */
export const TOKEN = ["hxo", "1".repeat(32), "2".repeat(12), "3".repeat(64)].join("_");

export const INCIDENT_ID = "aaaaaaaa-0000-4000-8000-000000000001";
export const INVESTIGATION_ID = "bbbbbbbb-0000-4000-8000-000000000002";
export const APPROVAL_ID = "cccccccc-0000-4000-8000-000000000003";
export const HASH = "d".repeat(64);

export const me = (role = "approver") => ({
  operator_id: "op",
  org_id: "org",
  name: "Sam",
  role,
  token_expires_at: "2030-01-01T00:00:00+00:00",
  token_expires_in_seconds: 8 * 3600,
  execute_requires_different_operator: false,
});

export const incident = (changes: Record<string, unknown> = {}) => ({
  id: INCIDENT_ID,
  app_id: "app",
  rule_id: "repeated_guard_blocks",
  correlation_key: "actor:<id>",
  title: "Repeated guard blocks",
  severity: "high",
  status: "open",
  first_seen: "2026-01-01T00:00:00+00:00",
  last_seen: "2026-01-01T00:05:00+00:00",
  item_count: 1,
  tags: [],
  acknowledged_by: null,
  resolved_by: null,
  evidence_status: "ready",
  ...changes,
});

export const investigation = (changes: Record<string, unknown> = {}) => ({
  investigation_id: INVESTIGATION_ID,
  incident_id: INCIDENT_ID,
  recommended_action: "disable_api_key",
  target: null,
  needs_human_target: true,
  candidates: [],
  approvable: true,
  reason_code: "approvable",
  incident_severity: "high",
  prompt_version: "investigator_v2",
  investigation_hash: HASH,
  created_at: "2026-01-01T00:06:00+00:00",
  will_change: { table: "api_keys", sets: { revoked_at: "now" }, untouched: [] },
  notice: "The report is untrusted text.",
  report: { summary: "Three blocks." },
  history: [],
  ...changes,
});

export type Route = unknown;

/** Replace `fetch`. A route is a JSON body, or a function of the request giving a `Response`. */
export function mockApi(routes: Record<string, Route>, role = "approver") {
  const all: Record<string, Route> = {
    me: me(role),
    incidents: { incidents: [], next_cursor: null },
    "approvals/pending": { pending: [] },
    approvals: { approvals: [], next_cursor: null },
    executions: { executions: [], next_cursor: null },
    ...routes,
  };
  const fetcher = vi.fn<typeof fetch>((input, init) => {
    const url = typeof input === "string" ? input : "unexpected";
    const path = url.replace("/v1/operator/", "").split("?")[0] ?? "";
    const route = all[path];
    if (route === undefined) return Promise.resolve(new Response("{}", { status: 404 }));
    if (typeof route === "function") {
      const answer = route as (url: string, init?: RequestInit) => Response | Promise<Response>;
      return Promise.resolve(answer(url, init));
    }
    return Promise.resolve(new Response(JSON.stringify(route), { status: 200 }));
  });
  vi.stubGlobal("fetch", fetcher);
  return fetcher;
}

/** Let resolved requests and the renders they cause happen. */
export async function settle() {
  for (let turn = 0; turn < 5; turn += 1) {
    await act(async () => {
      await new Promise((resolve) => {
        queueMicrotask(() => {
          resolve(null);
        });
      });
    });
  }
}

export async function signIn(token = TOKEN) {
  const input = screen.getByLabelText<HTMLInputElement>("Operator token");
  input.value = token;
  fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
  await settle();
  return input;
}

export async function click(name: string | RegExp) {
  fireEvent.click(await screen.findByRole("button", { name }));
  await settle();
}
