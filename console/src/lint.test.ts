// @vitest-environment node
/** The lint rules that keep HTML sinks and browser storage out of the console. */

import { ESLint } from "eslint";
import { describe, expect, it } from "vitest";

const BANNED = [
  "export const a = (s: string) => <p dangerouslySetInnerHTML={{ __html: s }} />;",
  "export const b = (e: HTMLElement, s: string) => { e.innerHTML = s; };",
  "export const c = (e: HTMLElement, s: string) => { e.insertAdjacentHTML('beforeend', s); };",
  "export const d = (s: string) => { localStorage.setItem('t', s); };",
  "export const e = (s: string) => { window.sessionStorage.setItem('t', s); };",
  "export const f = (s: string) => { document.cookie = s; };",
  "export const g = (s: string) => { console.log(s); };",
];

describe("lint", () => {
  it("rejects every way of rendering HTML or keeping the token", { timeout: 60_000 }, async () => {
    const eslint = new ESLint();
    for (const code of BANNED) {
      // Linted as the application's own entry file, so the same rules and types apply.
      const [result] = await eslint.lintText(code, { filePath: "src/main.tsx" });
      const rules = result?.messages.map((message) => message.ruleId ?? "parse error") ?? [];
      expect(
        rules.filter((rule) => rule.startsWith("no-")),
        code,
      ).not.toHaveLength(0);
    }
  });
});
