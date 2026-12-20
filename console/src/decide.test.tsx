/** Approve, deny and execute. Every value here is synthetic. */

import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { App } from "./App";
import { Session } from "./session";
import {
  APPROVAL_ID,
  HASH,
  incident,
  INCIDENT_ID,
  INVESTIGATION_ID,
  investigation,
  me,
  mockApi,
  settle,
  signIn,
  TOKEN,
  type Route,
} from "./testing";

afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

const KEY_ID = "eeeeeeee-0000-4000-8000-0000000000ab";
const LAST = "000000ab";
/** Shaped like an approval token and built here, so no token-shaped text is in any file. */
const APPROVAL_TOKEN = ["hxp", "4".repeat(32), "5".repeat(12), "6".repeat(64)].join("_");
const APPROVE = `investigations/${INVESTIGATION_ID}/approve`;
const DENY = `investigations/${INVESTIGATION_ID}/deny`;
const EXECUTE = `approvals/${APPROVAL_ID}/execute`;
const EXECUTION = `approvals/${APPROVAL_ID}/execution`;
const PAYLOAD = '<img src=x onerror="window.pwned=1"><script>window.pwned=1</script>';

const json = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers });
const answer =
  (status: number, detail: unknown = "SERVER-DETAIL-canary") =>
  () =>
    json({ detail }, status);

const view = (changes: Record<string, unknown> = {}) =>
  investigation({
    candidates: [{ kind: "api_key", id: KEY_ID, label: "gateway key" }],
    target_detail: null,
    ...changes,
  });

/** A guard action: a known target, nothing to choose, and reversible. */
const reversible = () =>
  view({
    recommended_action: "enable_guard_block_mode",
    needs_human_target: false,
    candidates: [],
    target: { kind: "org", id: KEY_ID },
    target_detail: { name: "Acme", count: 1 },
  });

const evidence = (changes: Record<string, unknown> = {}) => ({
  ...incident({ item_count: 3 }),
  evidence_notice: "Untrusted data.",
  items_truncated: false,
  items: [{ item_id: "i", item_type: "event", label: "tool call", seen_at: "now" }],
  evidence: [
    { item_id: "i", status: "masked", masked: {}, untrusted_fields: { path: "../../etc" } },
  ],
  investigations: [],
  actions_available_now: ["disable_api_key", "escalate_to_human"],
  ...changes,
});

const issued = (action = "disable_api_key", life = 120) =>
  json({
    approval_id: APPROVAL_ID,
    approval_token: APPROVAL_TOKEN,
    expires_at: new Date(Date.now() + life * 1000).toISOString(),
    investigation_id: INVESTIGATION_ID,
    action,
    target: { kind: "api_key", id: KEY_ID },
    snapshot_sha256: HASH,
  });

const executed = (changes: Record<string, unknown> = {}) => ({
  approval_id: APPROVAL_ID,
  execution_id: "f".repeat(8),
  investigation_id: INVESTIGATION_ID,
  incident_id: INCIDENT_ID,
  action: "disable_api_key",
  target: { kind: "api_key", id: KEY_ID },
  outcome: "applied",
  result: {},
  will_change: {},
  executed_by: { name: "Sam", role: "approver" },
  executed_at: "t",
  verify: { state: "verify_passed", outcome: "ok", detail: null, at: "t" },
  alert: { state: "not_needed", outcome: null, detail: null },
  replayed: false,
  ...changes,
});

const byRole = (name: string | RegExp) => screen.getByRole("button", { name });
const press = async (name: string | RegExp) => {
  fireEvent.click(byRole(name));
  await settle();
};
const absent = (name: string | RegExp) => {
  expect(screen.queryByRole("button", { name })).toBeNull();
};
const disabled = (name: string | RegExp) => byRole(name).hasAttribute("disabled");
const page = () => document.body.textContent;

type Fetcher = ReturnType<typeof mockApi>;
const posts = (fetcher: Fetcher) =>
  fetcher.mock.calls
    .filter(([, init]) => init?.method === "POST")
    .map(([url, init]) => ({
      path: (url as string).replace("/v1/operator/", ""),
      body: JSON.parse(init?.body as string) as Record<string, unknown>,
      init,
    }));
const gets = (fetcher: Fetcher, path: string) =>
  fetcher.mock.calls.filter(([url]) => url === `/v1/operator/${path}`).length;

async function open(
  routes: Record<string, Route> = {},
  { current = view(), role = "approver" }: { current?: unknown; role?: string } = {},
): Promise<Fetcher> {
  const fetcher = mockApi(
    {
      "approvals/pending": { pending: [current] },
      [`investigations/${INVESTIGATION_ID}`]: current,
      [`incidents/${INCIDENT_ID}`]: evidence(),
      ...routes,
    },
    role,
  );
  render(<App />);
  await signIn();
  await press("approvals");
  await press((current as { recommended_action: string }).recommended_action);
  return fetcher;
}

function choose() {
  fireEvent.click(screen.getByRole("radio"));
}

function type(label: RegExp | string, value: string) {
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

async function approveKey() {
  choose();
  await press("Approve");
}

const CONFIRM = /Type the last 8 characters/;

describe("the decide screen", () => {
  it("puts the evidence first and the model's report last, closed", async () => {
    await open();
    const headings = [...document.querySelectorAll("h3, summary")].map((node) => node.textContent);
    expect(headings).toEqual([
      "Evidence",
      "Proposed action and target",
      "What would change",
      "Can it be undone?",
      "Decide",
      "Operator CLI commands",
      "Decision history",
      "Model report: model output, can be steered by text in the evidence",
    ]);
    expect(document.querySelector<HTMLDetailsElement>("details.report")?.open).toBe(false);
    expect(page()).toContain("Evidence shown for 1 of 3 items.");
    expect(page()).toContain("The model chose this action.");
    expect(page()).toContain("No. A new key must be issued");
  });

  it("names the target and what would change, without the model's words", async () => {
    await open({}, { current: reversible() });
    expect(page()).toContain("Acme");
    expect(page()).toContain(KEY_ID);
    expect(page()).toContain("The whole organization's guard.");
    expect(page()).toContain("guard-settings-set");
  });

  it("decides nothing while the evidence is not on screen", async () => {
    await open({ [`incidents/${INCIDENT_ID}`]: answer(503) });
    choose();
    expect(disabled("Approve")).toBe(true);
    expect(disabled("Deny (final)")).toBe(true);
  });

  it("lets a viewer read the same screen with no control at all", async () => {
    await open({}, { role: "viewer" });
    expect(page()).toContain("Evidence shown for 1 of 3 items.");
    expect(page()).toContain("Can it be undone?");
    absent(/approve|deny|execute/i);
    expect(document.querySelector("input")).toBeNull();
  });
});

describe("approving", () => {
  it("sends the reviewed hash, the chosen key, the reason and a short life", async () => {
    const fetcher = await open({ [APPROVE]: () => issued() });
    expect(disabled("Approve")).toBe(true); // no key is chosen for the operator
    expect(screen.getByRole<HTMLInputElement>("radio").checked).toBe(false);
    type(/Reason/, "  looks real  ");
    await approveKey();
    expect(posts(fetcher).map(({ path, body }) => [path, body])).toEqual([
      [
        APPROVE,
        { investigation_hash: HASH, target_id: KEY_ID, reason: "looks real", ttl_seconds: 120 },
      ],
    ]);
    expect(page()).toContain("Approved. Nothing has run yet.");
    absent("Approve");
  });

  it("asks for the server's own life, silently, when 120 seconds is refused", async () => {
    let calls = 0;
    const fetcher = await open({
      [APPROVE]: () => (++calls === 1 ? answer(422, "ttl_out_of_range")() : issued("x", 60)),
    });
    await approveKey();
    expect(posts(fetcher).map(({ body }) => body["ttl_seconds"])).toEqual([120, undefined]);
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.getByRole("timer").textContent).toBe("Approval expires in 1:00");
  });

  it("sends a second time for no other refusal", async () => {
    const fetcher = await open({ [APPROVE]: answer(422, "reason_invalid") });
    await approveKey();
    expect(posts(fetcher)).toHaveLength(1);
  });

  it.each(["a\u202eb", "x".repeat(501)])("sends no reason the server would refuse", async (bad) => {
    await open();
    choose();
    type(/Reason/, bad);
    expect(disabled("Approve")).toBe(true);
    expect(disabled("Deny (final)")).toBe(true);
  });
});

describe("a server that requires a different operator to execute", () => {
  const two = (value: unknown) => ({
    me: { ...me(), execute_requires_different_operator: value },
  });

  it("offers approval when the setting is off", async () => {
    await open(two(false));
    expect(byRole("Approve")).toBeDefined();
    expect(page()).not.toContain("requires a different operator");
    expect(page()).not.toContain("hawkxdr-operator execute");
  });

  it.each([true, undefined])("offers only Deny when it is %s", async (value) => {
    const fetcher = await open(two(value));
    absent("Approve");
    expect(byRole("Deny (final)")).toBeDefined();
    expect(page()).toContain("requires a different operator to execute");
    const commands = document.querySelector(".decide pre")?.textContent ?? "";
    expect(commands).toContain("# First operator:\nhawkxdr-operator approve");
    expect(commands).toContain("# Second operator");
    expect(commands).toContain("hawkxdr-operator execute <APPROVAL_ID> --approval-token-env");
    expect(commands).not.toMatch(/hx[a-z]_/);
    expect(document.querySelector<HTMLDetailsElement>(".decide details")?.open).toBe(true);
    expect(posts(fetcher)).toHaveLength(0);
  });

  it("fills in a live approval made with the CLI, for the second operator", async () => {
    await open(
      {
        ...two(true),
        approvals: {
          approvals: [
            {
              investigation_id: INVESTIGATION_ID,
              approval_id: APPROVAL_ID,
              approval_state: "active",
              expires_at: new Date(Date.now() + 60_000).toISOString(),
            },
          ],
          next_cursor: null,
        },
      },
      { current: view({ approvable: false, reason_code: "approval_active" }) },
    );
    expect(page()).toContain(`hawkxdr-operator execute ${APPROVAL_ID} `);
    expect(page()).toContain("blocks a new one until");
    absent("Approve");
  });
});

describe("executing", () => {
  it("needs the target's last characters typed exactly for what cannot be undone", async () => {
    const fetcher = await open({ [APPROVE]: () => issued(), [EXECUTE]: executed() });
    await approveKey();
    expect(page()).toContain("This cannot be undone.");
    for (const wrong of ["", "000000a", "000000AB", "00000000", `${LAST} `]) {
      type(CONFIRM, wrong);
      expect(disabled("Execute")).toBe(true);
    }
    type(CONFIRM, LAST);
    await press("Execute");
    const sent = posts(fetcher)[1];
    expect(sent?.path).toBe(EXECUTE);
    expect(sent?.body).toEqual({ approval_token: APPROVAL_TOKEN });
    expect(page()).toContain("Verified: the action holds");
    absent("Execute");
    absent("Deny (final)");
  });

  it("asks for typing for an action it does not know", async () => {
    await open({ [APPROVE]: () => issued("delete_everything") });
    await approveKey();
    expect(screen.getByLabelText(CONFIRM)).toBeDefined();
  });

  it("needs a second click, not a double click, for what can be undone", async () => {
    const fetcher = await open(
      { [APPROVE]: () => issued("enable_guard_block_mode"), [EXECUTE]: executed() },
      { current: reversible() },
    );
    await press("Approve");
    expect(screen.queryByLabelText(CONFIRM)).toBeNull();
    const first = byRole("Execute");
    fireEvent.click(first);
    fireEvent.click(first); // the same element again, as a double click would
    await settle();
    expect(posts(fetcher)).toHaveLength(1); // the approve only
    const buttons = [...document.querySelectorAll(".execute .buttons button")];
    expect(buttons.map((node) => node.textContent)).toEqual(["Cancel", "Confirm execute"]);
    // Where the second half of a real double click can land: neither button answers it.
    fireEvent.click(byRole("Cancel"), { detail: 2 });
    fireEvent.click(byRole("Confirm execute"), { detail: 2 });
    await settle();
    expect(posts(fetcher)).toHaveLength(1);
    await press("Confirm execute");
    expect(posts(fetcher).map(({ path }) => path)).toEqual([APPROVE, EXECUTE]);
  });

  it("warns loudly when verification failed and no alert went out", async () => {
    await open({
      [APPROVE]: () => issued(),
      [EXECUTE]: executed({
        verify: { state: "verify_failed", outcome: "still_active", detail: null, at: "t" },
        alert: { state: "alert_failed", outcome: "no_destination", detail: null },
        replayed: true,
      }),
    });
    await approveKey();
    type(CONFIRM, LAST);
    await press("Execute");
    expect(screen.getByRole("alert").textContent).toContain("Verification FAILED (still_active)");
    expect(page()).toContain("NO alert was delivered (no_destination). Tell someone yourself.");
    expect(page()).toContain("had already been executed");
  });

  it("keeps the token while verification is pending, to finish it", async () => {
    let calls = 0;
    const pending = executed({
      verify: { state: "pending", outcome: null, detail: null, at: null },
    });
    const fetcher = await open({
      [APPROVE]: () => issued(),
      [EXECUTE]: () => json(++calls === 1 ? pending : executed({ replayed: true })),
    });
    await approveKey();
    type(CONFIRM, LAST);
    await press("Execute");
    expect(page()).toContain("Not verified yet.");
    await press("Finish verification");
    expect(page()).toContain("Verified: the action holds");
    absent("Finish verification");
    expect(posts(fetcher).filter(({ path }) => path === EXECUTE)).toHaveLength(2);
  });
});

describe("one request at a time", () => {
  const never = () => new Promise<Response>(() => undefined);

  it.each([
    ["Approve", APPROVE],
    ["Deny (final)", DENY],
  ])("sends %s once for a double click", async (name, path) => {
    const fetcher = await open({ [path]: never });
    choose();
    const button = byRole(name);
    fireEvent.click(button);
    fireEvent.click(button);
    await settle();
    expect(posts(fetcher)).toHaveLength(1);
    expect(disabled(/Deny|Denying/)).toBe(true);
  });

  it("sends execute once, and still once after leaving the screen and coming back", async () => {
    const fetcher = await open({ [APPROVE]: () => issued(), [EXECUTE]: never });
    await approveKey();
    type(CONFIRM, LAST);
    const button = byRole("Execute");
    fireEvent.click(button);
    fireEvent.click(button);
    await settle();
    await press("approvals");
    await press("disable_api_key");
    expect(disabled("Executing…")).toBe(true);
    expect(disabled("Deny (final)")).toBe(true);
    expect(posts(fetcher).filter(({ path }) => path === EXECUTE)).toHaveLength(1);
  });

  it("is guarded below the buttons too", async () => {
    const fetcher = mockApi({ [APPROVE]: never });
    const session = new Session(TOKEN, 60_000, () => undefined);
    const approval = { investigationHash: HASH, targetId: null, targetName: null, reason: "" };
    void session.decisions.approve(INVESTIGATION_ID, approval);
    void session.decisions.approve(INVESTIGATION_ID, approval);
    void session.decisions.deny(INVESTIGATION_ID, "");
    await settle();
    expect(posts(fetcher)).toHaveLength(1);
  });

  it("keeps nothing of an answer that arrives after sign out", async () => {
    let release: (response: Response) => void = () => undefined;
    mockApi({
      [APPROVE]: () => new Promise<Response>((resolve) => (release = resolve)),
    });
    const session = new Session(TOKEN, 60_000, () => undefined);
    const approval = { investigationHash: HASH, targetId: null, targetName: null, reason: "" };
    const running = session.decisions.approve(INVESTIGATION_ID, approval);
    session.end("logout");
    release(issued());
    await running;
    expect(session.decisions.desk(INVESTIGATION_ID).held).toBeNull();
  });
});

describe("the countdown", () => {
  const fake = () =>
    vi.useFakeTimers({
      toFake: ["Date", "setTimeout", "clearTimeout", "setInterval", "clearInterval"],
    });
  const advance = async (ms: number) => {
    await act(async () => {
      await vi.advanceTimersByTimeAsync(ms);
    });
    await settle();
  };

  it("counts down, then says it expired and offers approval again", async () => {
    fake();
    const fetcher = await open({ [APPROVE]: () => issued() });
    await approveKey();
    expect(screen.getByRole("timer").textContent).toBe("Approval expires in 2:00");
    await advance(61_000);
    expect(screen.getByRole("timer").textContent).toBe("Approval expires in 0:59");
    const before = gets(fetcher, `investigations/${INVESTIGATION_ID}`);
    await advance(60_000);
    expect(screen.getByRole("alert").textContent).toBe(
      "This approval expired before it was executed. Approve again, or deny.",
    );
    absent("Execute");
    expect(byRole("Approve")).toBeDefined();
    expect(byRole("Deny (final)")).toBeDefined();
    expect(gets(fetcher, `investigations/${INVESTIGATION_ID}`)).toBe(before + 1);
  });

  it("measures the life by the server's clock, not this computer's", async () => {
    // The Date header loses the fraction of a second, which must not show as more than 2:00.
    fake();
    const server = Date.now() + 3_600_000;
    await open({
      [APPROVE]: () =>
        json(
          {
            approval_id: APPROVAL_ID,
            approval_token: APPROVAL_TOKEN,
            expires_at: new Date(server + 120_000).toISOString(),
            action: "disable_api_key",
            target: { id: KEY_ID },
          },
          200,
          { Date: new Date(server).toUTCString() },
        ),
    });
    await approveKey();
    expect(screen.getByRole("timer").textContent).toBe("Approval expires in 2:00");
  });
});

describe("answers that are not a success", () => {
  const stale: [string, string][] = [
    ["investigation_changed", "the investigation changed"],
    ["target_changed", "the target changed"],
    ["stale_severity", "severity changed"],
    ["stale_prompt", "prompt changed"],
    ["no_longer_fits", "no longer fits"],
  ];

  it.each(stale)("%s: says it is out of date and reads it all again", async (code, words) => {
    const fetcher = await open({ [APPROVE]: answer(409, code) });
    const before = gets(fetcher, `investigations/${INVESTIGATION_ID}`);
    const evidenceBefore = gets(fetcher, `incidents/${INCIDENT_ID}`);
    type(/Reason/, "typed before");
    await approveKey();
    expect(screen.getByRole("alert").textContent).toContain("out of date");
    expect(screen.getByRole("alert").textContent).toContain(words);
    expect(gets(fetcher, `investigations/${INVESTIGATION_ID}`)).toBe(before + 1);
    expect(gets(fetcher, `incidents/${INCIDENT_ID}`)).toBe(evidenceBefore + 1);
    expect(screen.getByRole<HTMLInputElement>("radio").checked).toBe(false);
    expect(screen.getByLabelText<HTMLInputElement>(/Reason/).value).toBe("");
    expect(posts(fetcher)).toHaveLength(1);
  });

  it.each([
    [409, "denied", "Already denied. A denial is final."],
    [409, "already_executed", "Already executed."],
    [409, "approval_active", "An approval is already live, and this page does not hold its token."],
    [409, "refused", "This approval can no longer be used"],
    [409, "same_operator", "requires a different operator to execute"],
    [403, "forbidden", "You are not allowed to do this."],
    [429, "rate_limited", "Too many decisions. Wait a minute, then try again."],
    [409, "SERVER-DETAIL-canary", "The request was refused. Nothing was done."],
    [409, "__proto__", "The request was refused. Nothing was done."],
    [413, undefined, "The request was refused. Nothing was done."],
  ])("%i %s: shows its own fixed words", async (status, code, words) => {
    const fetcher = await open({ [APPROVE]: answer(status, code) });
    await approveKey();
    expect(screen.getByRole("alert").textContent).toContain(words);
    expect(page()).not.toContain("SERVER-DETAIL-canary");
    expect(posts(fetcher)).toHaveLength(1);
  });

  it("signs out on 401", async () => {
    await open({ [APPROVE]: answer(401) });
    await approveKey();
    expect(screen.getByRole("status").textContent).toBe(
      "Your session is not valid. Sign in again.",
    );
    expect(screen.getByLabelText("Operator token")).toBeDefined();
  });

  it.each([
    ["a 500", answer(500)],
    ["a 504", answer(504)],
    ["a lost connection", () => Promise.reject(new TypeError(`Bearer ${TOKEN}`))],
    ["a redirect", () => new Response(null, { status: 302 })],
    ["an unreadable answer", () => new Response("<html>", { status: 200 })],
  ])("never sends again after %s", async (_, lost) => {
    vi.useFakeTimers({ toFake: ["setTimeout", "setInterval", "Date"] });
    const fetcher = await open({ [DENY]: lost });
    await press("Deny (final)");
    expect(screen.getByRole("alert").textContent).toContain("The result is unknown");
    expect(page()).not.toContain("Bearer");
    await act(async () => {
      await vi.advanceTimersByTimeAsync(600_000);
    });
    expect(posts(fetcher)).toHaveLength(1);
  });

  it("after a lost execute, checks the state or sends again only when asked", async () => {
    let calls = 0;
    const fetcher = await open({
      [APPROVE]: () => issued(),
      [EXECUTE]: () => (++calls === 1 ? answer(502)() : json(executed({ replayed: true }))),
      [EXECUTION]: answer(404),
    });
    await approveKey();
    type(CONFIRM, LAST);
    await press("Execute");
    expect(screen.getByRole("alert").textContent).toContain("The result is unknown");
    await press("Check state");
    expect(page()).toContain("No execution is recorded.");
    expect(calls).toBe(1);
    await press("Execute");
    expect(page()).toContain("This is that first result.");
    expect(posts(fetcher).filter(({ path }) => path === EXECUTE)).toHaveLength(2);
  });

  it.each(["target_changed", "stale_severity", "same_operator", "refused"])(
    "execute refused with %s gives the approval up",
    async (code) => {
      const fetcher = await open({ [APPROVE]: () => issued(), [EXECUTE]: answer(409, code) });
      await approveKey();
      type(CONFIRM, LAST);
      await press("Execute");
      absent("Execute");
      expect(screen.getByRole("alert")).toBeDefined();
      // Only an approval the server no longer holds lets a new one be offered at once.
      if (code === "refused") expect(byRole("Approve")).toBeDefined();
      else {
        absent("Approve");
        expect(page()).toContain("blocks a new one until");
      }
      expect(posts(fetcher)).toHaveLength(2);
    },
  );

  it("keeps the approval when execute was only rate limited", async () => {
    await open({ [APPROVE]: () => issued(), [EXECUTE]: answer(429) });
    await approveKey();
    type(CONFIRM, LAST);
    await press("Execute");
    expect(screen.getByRole("alert").textContent).toContain("Too many decisions");
    expect(disabled("Execute")).toBe(false);
    absent("Check state");
  });
});

describe("denying", () => {
  it("needs no confirmation and says it is final", async () => {
    let current: unknown = view();
    const fetcher = await open({
      [`investigations/${INVESTIGATION_ID}`]: () => json(current),
      [DENY]: () => {
        current = view({ approvable: false, reason_code: "denied" });
        return json({ record_id: "r", investigation_id: INVESTIGATION_ID });
      },
    });
    type(/Reason/, "not this one");
    await press("Deny (final)");
    expect(posts(fetcher).map(({ body }) => body)).toEqual([{ reason: "not this one" }]);
    expect(screen.getByRole("status").textContent).toBe("Denied. This is final.");
    absent(/Approve|Deny/);
  });
});

describe("hostile text in a reason and a report", () => {
  it("is shown as text, never as markup", async () => {
    const hostile = view({
      report: { summary: PAYLOAD, reasoning: [PAYLOAD] },
      history: [
        { kind: "denied", operator: "x", operator_role: "approver", at: "t", reason: PAYLOAD },
      ],
    });
    await open({ [APPROVE]: () => issued() }, { current: hostile });
    type(/Reason/, PAYLOAD);
    await approveKey();
    // The report's summary and the reason in the history; its reasoning is shown as JSON text.
    expect(screen.getAllByText(PAYLOAD)).toHaveLength(2);
    expect(page()).toContain('["<img src=x');
    expect(screen.getByLabelText<HTMLInputElement>(/Reason/).value).toBe(PAYLOAD);
    expect(document.querySelector("img, script, iframe, a")).toBeNull();
    expect((window as unknown as Record<string, unknown>)["pwned"]).toBeUndefined();
  });
});

describe("tokens", () => {
  it("reach no storage, URL, console or page", async () => {
    const stored = vi.spyOn(Storage.prototype, "setItem");
    const cookies = vi.spyOn(document, "cookie", "set");
    const pushed = vi.spyOn(history, "pushState");
    const replaced = vi.spyOn(history, "replaceState");
    const logged = (["log", "info", "warn", "error", "debug"] as const).map((name) =>
      vi.spyOn(console, name),
    );
    let calls = 0;
    const fetcher = await open({
      [APPROVE]: () => issued(),
      [EXECUTE]: () => (++calls === 1 ? answer(502)() : json(executed())),
    });
    const clean = () => {
      const html = document.documentElement.outerHTML;
      const values = [...document.querySelectorAll("input")].map((node) => node.value);
      for (const token of [TOKEN, APPROVAL_TOKEN]) {
        expect(html).not.toContain(token.slice(-64));
        expect(values.join()).not.toContain(token.slice(-64));
      }
      expect(html).not.toMatch(/hx[op]_[0-9a-f]/);
    };
    await approveKey();
    clean();
    type(CONFIRM, LAST);
    await press("Execute");
    clean();
    await press("Execute");
    clean();
    for (const spy of [stored, cookies, pushed, replaced, ...logged]) {
      expect(spy).not.toHaveBeenCalled();
    }
    expect(window.location.href).not.toMatch(/hx[a-z]_/);
    for (const [url, init] of fetcher.mock.calls) {
      expect(url as string).not.toMatch(/hx[a-z]_/);
      expect(init?.credentials).toBe("omit");
      expect(init?.redirect).toBe("manual");
      const sent = typeof init?.body === "string" ? init.body : "";
      // The approval token travels in the body of execute, and nowhere else.
      expect(JSON.stringify(init?.headers)).not.toContain("hxp_");
      if (!(url as string).endsWith("/execute")) {
        expect(sent).not.toContain("hxp_");
      }
      expect(sent).not.toContain("hxo_");
    }
  });

  it("are forgotten on sign out", async () => {
    const fetcher = await open({ [APPROVE]: () => issued() });
    await approveKey();
    await press("Sign out");
    await signIn();
    await press("approvals");
    await press("disable_api_key");
    absent("Execute");
    expect(posts(fetcher)).toHaveLength(1);
  });
});
