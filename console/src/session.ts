/**
 * The only holder of the operator token. It lives in a private field of one object in memory: not
 * in storage, cookies, the URL, React state or any error. Ending the session forgets it and aborts
 * the requests in flight.
 */

import { ApiError } from "./api";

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
    this.#onEnd(reason);
  }

  /** `GET /v1/operator/<path>` on this origin. The console sends nothing but reads. */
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
}
