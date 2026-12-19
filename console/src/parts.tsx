import type { ReactNode } from "react";

import { T } from "./safeText";

/** Show `children` only to approvers. Presentation only: the server decides what is allowed. */
export function RequireApprover({ role, children }: { role: string; children: ReactNode }) {
  return role === "approver" ? <>{children}</> : null;
}

export function Status({ error, loading }: { error: string | null; loading: boolean }) {
  if (error !== null) {
    return (
      <p className="error" role="alert">
        {error}
      </p>
    );
  }
  return loading ? <p>Loading…</p> : null;
}

export function Heading({ title, onReload }: { title: string; onReload: () => void }) {
  return (
    <div className="heading">
      <h2>{title}</h2>
      <button type="button" onClick={onReload}>
        Refresh
      </button>
    </div>
  );
}

export function LoadMore({ more }: { more: (() => void) | null }) {
  return more === null ? null : (
    <button type="button" onClick={more}>
      Load more
    </button>
  );
}

export function Open({ label, onClick }: { label: string; onClick: () => void }) {
  return (
    <button type="button" className="link" onClick={onClick}>
      <T value={label} />
    </button>
  );
}

/** Where the console is. Kept in memory: the URL never changes. */
export type View =
  | { name: "incidents" }
  | { name: "incident"; id: string }
  | { name: "investigation"; id: string }
  | { name: "approvals" }
  | { name: "executions" }
  | { name: "execution"; approvalId: string }
  | { name: "audit" };
