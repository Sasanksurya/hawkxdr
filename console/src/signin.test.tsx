import { cleanup, render, screen, fireEvent, act } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { App } from "./App";
import { idleMinutes } from "./config";
import { click, incident, me, mockApi, settle, signIn, TOKEN } from "./testing";

afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

const signedOut = () => screen.queryByLabelText("Operator token") !== null;

describe("the sign-in field", () => {
  it("is a password field that no browser is asked to save or submit", async () => {
    mockApi({});
    const { container } = render(<App />);
    const input = screen.getByLabelText("Operator token");
    expect(input.getAttribute("type")).toBe("password");
    expect(input.getAttribute("autocomplete")).toBe("off");
    expect(input.getAttribute("name")).toBeNull();
    expect(container.querySelector("form")?.getAttribute("autocomplete")).toBe("off");
    await settle();
  });

  it("is emptied at once, also when the token is refused", async () => {
    mockApi({ me: () => new Response("{}", { status: 401 }) });
    render(<App />);
    const input = await signIn();
    expect(input.value).toBe("");
    expect(signedOut()).toBe(true);
  });

  it("sends nothing for text that is not an operator token", async () => {
    const fetcher = mockApi({});
    render(<App />);
    await signIn("hxp_something");
    expect(fetcher).not.toHaveBeenCalled();
    expect(screen.getByRole("alert").textContent).toBe("That is not an operator token.");
  });
});

describe("the token", () => {
  const written: string[] = [];
  let setItem = () => 0;

  beforeEach(() => {
    written.length = 0;
    const record = (...values: unknown[]) => {
      written.push(values.map((value) => String(value)).join(" "));
    };
    const stored = vi.spyOn(Storage.prototype, "setItem").mockImplementation(record);
    setItem = () => stored.mock.calls.length;
    vi.spyOn(Document.prototype, "cookie", "set").mockImplementation(record);
    vi.spyOn(window.history, "pushState").mockImplementation((...args) => {
      record(args[2]);
    });
    vi.spyOn(window.history, "replaceState").mockImplementation((...args) => {
      record(args[2]);
    });
    for (const level of ["log", "info", "warn", "error", "debug"] as const) {
      vi.spyOn(console, level).mockImplementation(record);
    }
  });

  const nowhere = () => {
    expect(written.join("\n")).not.toContain("hxo_");
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
    expect(document.cookie).toBe("");
    expect(window.location.href).not.toContain("hxo_");
    expect(document.documentElement.outerHTML).not.toContain("hxo_");
  };

  it("is never written to storage, cookies, the URL, the page or the console", async () => {
    const fetcher = mockApi({
      incidents: { incidents: [incident()], next_cursor: null },
      "audit/status": () => new Response("{}", { status: 500 }),
    });
    render(<App />);
    await signIn();
    nowhere();
    await click("audit");
    await click("executions");
    await click("Sign out");
    nowhere();
    expect(setItem()).toBe(0);
    for (const [url, init] of fetcher.mock.calls) {
      expect(url).not.toContain(TOKEN);
      expect(init?.method).toBe("GET");
      expect(init?.credentials).toBe("omit");
      expect(new Headers(init?.headers).get("authorization")).toBe(`Bearer ${TOKEN}`);
    }
  });

  it("is not in the error of a request that could not be made", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError(`bad header ${TOKEN}`)));
    render(<App />);
    await signIn();
    expect(screen.getByRole("alert").textContent).toBe("The service could not be reached.");
    nowhere();
  });

  it("is forgotten on sign out and on a reload", async () => {
    const fetcher = mockApi({});
    const first = render(<App />);
    await signIn();
    await click("Sign out");
    expect(signedOut()).toBe(true);
    const calls = fetcher.mock.calls.length;
    first.unmount();
    render(<App />); // A reload starts the application again with nothing.
    await settle();
    expect(signedOut()).toBe(true);
    expect(fetcher.mock.calls.length).toBe(calls);
  });

  it("is forgotten when the page is hidden for the back button", async () => {
    mockApi({ incidents: { incidents: [incident()], next_cursor: null } });
    render(<App />);
    await signIn();
    act(() => {
      window.dispatchEvent(new Event("pagehide"));
    });
    expect(signedOut()).toBe(true);
    expect(screen.queryByText("Repeated guard blocks")).toBeNull();
  });
});

describe("a session that is left alone", () => {
  const MINUTE = 60_000;

  async function start(role = "approver", expiresIn = 8 * 3600) {
    vi.useFakeTimers({ toFake: ["Date", "setInterval", "clearInterval"] });
    mockApi({ me: { ...me(role), token_expires_in_seconds: expiresIn } });
    render(<App idleMs={15 * MINUTE} />);
    await signIn();
    expect(signedOut()).toBe(false);
  }

  const wait = (ms: number) => {
    act(() => {
      vi.advanceTimersByTime(ms);
    });
  };

  it("ends after the idle timeout", async () => {
    await start();
    wait(14 * MINUTE);
    expect(signedOut()).toBe(false);
    wait(MINUTE);
    expect(signedOut()).toBe(true);
    expect(screen.getByRole("status").textContent).toContain("without activity");
  });

  it("stays while the operator does something", async () => {
    await start();
    for (let turn = 0; turn < 3; turn += 1) {
      wait(10 * MINUTE);
      fireEvent.keyDown(window);
    }
    expect(signedOut()).toBe(false);
  });

  it("ends on the first click after the computer slept, without doing what was clicked", async () => {
    await start();
    vi.setSystemTime(Date.now() + 60 * MINUTE); // no timer ran
    act(() => {
      fireEvent.pointerDown(screen.getByRole("button", { name: "audit" }));
    });
    expect(signedOut()).toBe(true);
  });

  it("ends when the token runs out, however busy", async () => {
    await start("viewer", 60);
    fireEvent.keyDown(window);
    wait(MINUTE + 5000);
    expect(screen.getByRole("status").textContent).toBe("Your token has expired.");
  });

  it("has a timeout of 1 to 60 minutes, 15 unless set", () => {
    expect([undefined, "", "0", "-5", "abc", "1.5"].map(idleMinutes)).toEqual(
      Array(6).fill(15),
    );
    expect(["1", "30", "61", "100000"].map(idleMinutes)).toEqual([1, 30, 60, 60]);
  });
});
