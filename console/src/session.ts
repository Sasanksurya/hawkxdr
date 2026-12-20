/**
 * The only holder of the operator token. It lives in a private field of one object in memory: not
 * in storage, cookies, the URL, React state or any error. Ending the session forgets it and aborts
 * the requests in flight. Approval tokens live in `decisions`, which this session owns and empties.
 */

import { ApiError } from "./api";
import { Decisions } from "./decisions";

/** What a decision's `POST` came to. `unknown`: it may or may not have been carried out. */
export type Posted =
  | { ok: true; body: unknown; serverNow: number | null }
  | { ok: false; failure: number | "unknown"; code: string | null };

export type EndReason = "logout" | "idle" | "expired" | "unauthorized" | "left";

const OPERATOR_TOKEN = /^hxo_[0-9a-f]{32}_[0-9a-f]{12}_[0-9a-f]{64}$/;

export function isOperatorToken(value: string): boolean {
  return OPERATOR_TOKEN.test(value);
}

export class Session {
  #token: string | null;
  #lastActivity: number;
  #expiresAt: number | null = null;
  readonly #abort = new AbortController();
  readonly #idleMs: number;
  readonly #onEnd: (reason: EndReason) => void;
  /** Approve, deny and execute. */
  readonly decisions = new Decisions(
    (path, body) => this.#post(path, body),
    (path) => this.get(path),
  );

  constructor(token: string, idleMs: number, onEnd: (reason: EndReason) => void) {
    this.#token = token;
    this.#idleMs = idleMs;
    this.#onEnd = onEnd;
    this.#lastActivity = Date.now();
  }

  get ended(): boolean {
    return this.#token === null;
  }

  /** End the session when the token itself runs out, as the server counted it. */
  expiresIn(seconds: number): void {
    this.#expiresAt = Date.now() + seconds * 1000;
  }

  /** End the session if it has been idle too long or its token has run out. */
  check(): void {
    if (this.#token === null) return;
    if (this.#expiresAt !== null && Date.now() >= this.#expiresAt) this.end("expired");
    else if (Date.now() - this.#lastActivity >= this.#idleMs) this.end("idle");
  }

  /** Note that the operator did something. A session already idle too long ends instead. */
  touch(): void {
    this.check();
    this.#lastActivity = Date.now();
  }

  end(reason: EndReason): void {
    if (this.#token === null) return;
    this.#token = null;
    this.#abort.abort();
    this.decisions.clear();
    this.#onEnd(reason);
  }

  /** `GET /v1/operator/<path>` on this origin. */
  async get<T>(path: string): Promise<T> {
    this.check();
    if (this.#token === null) throw new ApiError(401);
    let response: Response;
    try {
      response = await fetch(`/v1/operator/${path}`, {
        method: "GET",
        headers: { Authorization: `Bearer ${this.#token}`, Accept: "application/json" },
        // A redirect could carry the token somewhere else: it is an error, never followed.
        redirect: "manual",
        credentials: "omit",
        cache: "no-store",
        referrerPolicy: "no-referrer",
        signal: this.#abort.signal,
      });
    } catch {
      // The browser's own error text is dropped: it can quote a header.
      throw new ApiError("network");
    }
    if (response.type === "opaqueredirect" || (response.status >= 300 && response.status < 400)) {
      throw new ApiError("redirect");
    }
    if (response.status === 401) {
      this.end("unauthorized");
      throw new ApiError(401);
    }
    if (!response.ok) throw new ApiError(response.status);
    try {
      return (await response.json()) as T;
    } catch {
      throw new ApiError("unreadable");
    }
  }

  /**
   * `POST /v1/operator/<path>`, sent once and never retried here. A failure's body is read only
   * for its closed code, which picks a fixed message; it is never shown.
   */
  async #post(path: string, body: Record<string, unknown>): Promise<Posted> {
    this.check();
    if (this.#token === null) return { ok: false, failure: 401, code: null };
    let response: Response;
    try {
      response = await fetch(`/v1/operator/${path}`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${this.#token}`,
          Accept: "application/json",
          "Content-Type": "application/json",
        },
        body: JSON.stringify(body),
        redirect: "manual",
        credentials: "omit",
        cache: "no-store",
        referrerPolicy: "no-referrer",
        signal: this.#abort.signal,
      });
    } catch {
      return { ok: false, failure: "unknown", code: null };
    }
    if (response.status === 401) {
      this.end("unauthorized");
      return { ok: false, failure: 401, code: null };
    }
    if (response.ok) {
      try {
        const sent = Date.parse(response.headers.get("date") ?? "");
        const serverNow = Number.isNaN(sent) ? null : sent;
        return { ok: true, body: (await response.json()) as unknown, serverNow };
      } catch {
        return { ok: false, failure: "unknown", code: null };
      }
    }
    // A redirect or a server error leaves it unknown whether the work was done.
    if (response.status < 400 || response.status >= 500) {
      return { ok: false, failure: "unknown", code: null };
    }
    let code: string | null = null;
    try {
      const detail = ((await response.json()) as { detail?: unknown }).detail;
      if (typeof detail === "string") code = detail;
    } catch {
      // No code: the status alone picks the message.
    }
    return { ok: false, failure: response.status, code };
  }
}
