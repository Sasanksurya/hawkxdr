import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";

import { App } from "./App";
import { visible } from "./safeText";
import {
  APPROVAL_ID,
  click,
  HASH,
  incident,
  INCIDENT_ID,
  INVESTIGATION_ID,
  investigation,
  mockApi,
  signIn,
  TOKEN,
} from "./testing";
import { commands } from "./views/DecidePanel";

afterEach(cleanup);

const PAYLOAD = '<img src=x onerror="window.pwned=1"><script>window.pwned=1</script>';
const BIDI = "\u202e";

const incidentRoutes = (text: string) => ({
  incidents: { incidents: [incident({ title: text, correlation_key: text })], next_cursor: null },
  [`incidents/${INCIDENT_ID}`]: {
    ...incident({ title: text }),
    evidence_notice: "Untrusted data.",
    items_truncated: false,
    items: [{ item_id: "i", item_type: "event", label: text, seen_at: "now" }],
    evidence: [
      { item_id: "i", status: "masked", masked: {}, untrusted_fields: { [text]: text } },
    ],
    investigations: [
      {
        investigation_id: INVESTIGATION_ID,
        recommended_action: text,
        model_action: null,
        status: "completed",
        result_code: text,
        incident_severity: "high",
        created_at: "now",
      },
    ],
    actions_available_now: ["escalate_to_human"],
  },
  [`investigations/${INVESTIGATION_ID}`]: investigation({
    report: { summary: text, reasoning: [text] },
    history: [{ kind: "denied", operator: text, operator_role: "approver", at: "t", reason: text }],
    candidates: [{ kind: "api_key", id: APPROVAL_ID, label: text }],
  }),
});

const inert = () => {
  expect(document.querySelector("img, script, iframe, a")).toBeNull();
  expect((window as unknown as Record<string, unknown>)["pwned"]).toBeUndefined();
};

describe("untrusted text", () => {
  it("is shown as text everywhere, never as markup", async () => {
    mockApi(incidentRoutes(PAYLOAD));
    render(<App />);
    await signIn();
    expect(screen.getByRole("button", { name: PAYLOAD })).toBeDefined();
    inert();
    await click(PAYLOAD); // the incident
    expect(screen.getAllByText(PAYLOAD).length).toBeGreaterThan(3);
    inert();
    await click(PAYLOAD); // the investigation
    expect(screen.getAllByText(PAYLOAD).length).toBeGreaterThan(2);
    inert();
  });

  it("shows characters that hide or reorder text as their code points", async () => {
    expect(visible(`a${BIDI}b\u200bc\u0000`)).toBe("a⟨U+202E⟩b⟨U+200B⟩c⟨U+0000⟩");
    expect(visible("a\nb", true)).toBe("a\nb");
    expect(visible("a\nb")).toBe("a⟨U+000A⟩b");
    expect(visible("x".repeat(5000))).toHaveLength(4000 + "… [cut]".length);
    mockApi(incidentRoutes(`pay${BIDI}load`));
    render(<App />);
    await signIn();
    expect(document.body.textContent).toContain("⟨U+202E⟩");
    expect(document.body.textContent).not.toContain(BIDI);
  });
});

async function openInvestigation(role: string, changes: Record<string, unknown> = {}) {
  mockApi(
    {
      "approvals/pending": { pending: [investigation(changes)] },
      [`investigations/${INVESTIGATION_ID}`]: investigation(changes),
    },
    role,
  );
  render(<App />);
  await signIn();
  await click("approvals");
  await click("disable_api_key");
}

describe("what each role sees", () => {
  it("shows the Decide panel to an approver", async () => {
    await openInvestigation("approver");
    expect(screen.getByRole("complementary", { name: "Decide" })).toBeDefined();
  });

  it.each(["viewer", "something else"])("hides it from %s", async (role) => {
    await openInvestigation(role);
    expect(screen.queryByRole("complementary", { name: "Decide" })).toBeNull();
    expect(document.body.textContent).not.toContain("hawkxdr-operator");
  });

  it.each(["viewer", "something else"])("offers no control that decides, to %s", async (role) => {
    await openInvestigation(role);
    expect(screen.queryByRole("button", { name: /approve|deny|execute/i })).toBeNull();
    expect(document.querySelector("input, fieldset")).toBeNull();
  });
});

describe("the Decide panel", () => {
  it("never shows a token, or a command that holds one", async () => {
    const hostile = `key ${TOKEN} and hxp_${"9".repeat(40)} and hxk_abcdef123456`;
    await openInvestigation("approver", {
      candidates: [{ kind: "api_key", id: APPROVAL_ID, label: hostile }],
    });
    const panel = screen.getByRole("complementary", { name: "Decide" }).textContent;
    expect(panel).toContain(`hawkxdr-operator show ${INVESTIGATION_ID}`);
    expect(panel).toContain(`--investigation-hash ${HASH} --target-id <CANDIDATE_ID>`);
    expect(panel).not.toMatch(/hx[a-z]_/i);
    expect(panel).not.toMatch(/token-env|TOKEN=|Bearer|Authorization|execute /);
    expect(panel).toContain("[token removed]");
    expect(document.documentElement.outerHTML).not.toContain(TOKEN.slice(0, 40) + "_");
  });

  it("builds no command from a value that is not exactly an ID and a hash", () => {
    const good = investigation();
    expect(commands(good)).toHaveLength(3);
    expect(commands({ ...good, investigation_id: "x; rm -rf ~" })).toEqual([]);
    expect(commands({ ...good, investigation_hash: `${HASH}; echo ${TOKEN}` })).toEqual([]);
    expect(commands({ ...good, reason_code: "denied" })).toEqual([]);
    expect(commands({ ...good, approvable: false, reason_code: "stale_severity" })).toHaveLength(2);
  });
});

describe("answers that are not a success", () => {
  const SECRET = "SERVER-DETAIL-canary";
  const refusal = (status: number) => () =>
    new Response(JSON.stringify({ detail: SECRET }), { status });

  it.each([
    [403, "You are not allowed to do this."],
    [429, "Too many requests. Wait a minute and try again."],
    [500, "The service is unavailable."],
  ])("shows only a closed message for %i", async (status, message) => {
    mockApi({ executions: refusal(status) });
    render(<App />);
    await signIn();
    await click("executions");
    expect(screen.getByRole("alert").textContent).toBe(message);
    expect(document.body.textContent).not.toContain(SECRET);
  });

  it("signs out on 401, with a closed message", async () => {
    mockApi({ executions: refusal(401) });
    render(<App />);
    await signIn();
    await click("executions");
    expect(screen.getByRole("status").textContent).toBe(
      "Your session is not valid. Sign in again.",
    );
    expect(screen.getByLabelText("Operator token")).toBeDefined();
    expect(document.body.textContent).not.toContain(SECRET);
  });

  it.each([
    [
      "a 302",
      () => new Response(null, { status: 302, headers: { Location: "https://evil.example/" } }),
    ],
    [
      "the browser's opaque redirect",
      () => ({ type: "opaqueredirect", status: 0, ok: false }) as Response,
    ],
  ])("does not follow %s", async (_, answer) => {
    const fetcher = mockApi({ executions: answer });
    render(<App />);
    await signIn();
    fetcher.mockClear();
    await click("executions");
    expect(screen.getByRole("alert").textContent).toBe(
      "The service answered with a redirect, which is not followed.",
    );
    expect(fetcher).toHaveBeenCalledTimes(1);
    expect(fetcher.mock.calls[0]?.[1]?.redirect).toBe("manual");
  });
});

describe("the views", () => {
  it("sends the filters to the server and follows its cursor", async () => {
    let page = 0;
    const fetcher = mockApi({
      // Every first page has a cursor; a page fetched with one is the last.
      incidents: (url: string) => {
        page += 1;
        return new Response(
          JSON.stringify({
            incidents: [incident({ id: `i${String(page)}`, title: `page ${String(page)}` })],
            next_cursor: url.includes("cursor=") ? null : "abc",
          }),
        );
      },
    });
    render(<App />);
    await signIn();
    const [severity, status] = screen.getAllByRole("combobox");
    fireEvent.change(severity as HTMLElement, { target: { value: "high" } });
    fireEvent.change(status as HTMLElement, { target: { value: "open" } });
    await click("Refresh");
    await click("Load more");
    const urls = fetcher.mock.calls.map(([url]) => url as string);
    expect(urls.at(-2)).toBe("/v1/operator/incidents?limit=50&severity=high&status=open");
    expect(urls.at(-1)).toBe(
      "/v1/operator/incidents?limit=50&severity=high&status=open&cursor=abc",
    );
    expect(screen.getAllByRole("row")).toHaveLength(3); // the header, and two pages of one
  });

  it("shows executions with their verify state", async () => {
    mockApi({
      executions: {
        executions: [
          {
            execution_id: "e",
            approval_id: APPROVAL_ID,
            investigation_id: INVESTIGATION_ID,
            action: "revoke_agent_tokens",
            outcome: "applied",
            verify_state: "verify_failed",
            alert_state: "alert_sent",
            executed_at: "t",
          },
        ],
        next_cursor: null,
      },
      [`approvals/${APPROVAL_ID}/execution`]: {
        action: "revoke_agent_tokens",
        target: {},
        outcome: "applied",
        result: {},
        will_change: {},
        executed_by: { name: "Sam", role: "approver" },
        executed_at: "t",
        verify: { state: "verify_failed", outcome: "still_active", detail: null, at: "t" },
        alert: { state: "alert_sent", outcome: "sent", detail: null },
      },
    });
    render(<App />);
    await signIn();
    await click("executions");
    expect(screen.getByText("verify_failed")).toBeDefined();
    await click("revoke_agent_tokens");
    expect(document.body.textContent).toContain("still_active");
  });

  it.each([
    [{ checked: true, ok: true }, "No break found."],
    [{ checked: true, ok: false }, "The chain is broken."],
    [{ checked: false, reason: "too_large", max_records: 5000 }, "more than 5000 records"],
  ])("labels the audit check as a self-check (%o)", async (status, expected) => {
    const notice = "self-check by the API, not an independent audit; no anchors checked";
    mockApi({ "audit/status": { notice, checked_at: "t", ...status } });
    render(<App />);
    await signIn();
    await click("audit");
    expect(screen.getByText(notice)).toBeDefined();
    expect(document.body.textContent).toContain(expected);
  });
});
