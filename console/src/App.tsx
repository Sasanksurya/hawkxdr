import { useCallback, useEffect, useState } from "react";
import { flushSync } from "react-dom";

import { messageOf, type Me } from "./api";
import { IDLE_MS } from "./config";
import type { View } from "./parts";
import { T } from "./safeText";
import { Session, type EndReason } from "./session";
import { Approvals } from "./views/Approvals";
import { Audit } from "./views/Audit";
import { ExecutionPage, Executions } from "./views/Executions";
import { IncidentPage, Incidents } from "./views/Incidents";
import { InvestigationPage } from "./views/Investigation";
import { SignIn } from "./views/SignIn";

const NOTICES: Record<EndReason, string> = {
  logout: "You are signed out.",
  idle: "You were signed out after a time without activity.",
  expired: "Your token has expired.",
  unauthorized: "Your session is not valid. Sign in again.",
  left: "You are signed out.",
};
const ACTIVITY = ["pointerdown", "keydown", "wheel", "touchstart"];
const CHECK_EVERY_MS = 5000;
const TABS = [
  { name: "incidents" },
  { name: "approvals" },
  { name: "executions" },
  { name: "audit" },
] as const;

interface SignedIn {
  session: Session;
  me: Me;
}

function Page({ session, me, view, go }: SignedIn & { view: View; go: (view: View) => void }) {
  switch (view.name) {
    case "incidents":
      return <Incidents session={session} go={go} />;
    case "incident":
      return <IncidentPage key={view.id} session={session} id={view.id} go={go} />;
    case "investigation":
      return (
        <InvestigationPage
          key={view.id}
          session={session}
          role={me.role}
          // Anything but a plain "no" from the server counts as yes: no approval is offered.
          twoOperators={me.execute_requires_different_operator !== false}
          id={view.id}
          go={go}
        />
      );
    case "approvals":
      return <Approvals session={session} go={go} />;
    case "executions":
      return <Executions session={session} go={go} />;
    case "execution":
      return <ExecutionPage session={session} approvalId={view.approvalId} />;
    case "audit":
      return <Audit session={session} />;
  }
}

export function App({ idleMs = IDLE_MS }: { idleMs?: number }) {
  const [signedIn, setSignedIn] = useState<SignedIn | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [view, setView] = useState<View>({ name: "incidents" });

  /** Returns why the token was not accepted, or null once signed in. */
  const signIn = useCallback(
    async (token: string): Promise<string | null> => {
      let established = false;
      const session = new Session(token, idleMs, (reason) => {
        if (!established) return;
        setSignedIn(null);
        setNotice(NOTICES[reason]);
      });
      try {
        const me = await session.get<Me>("me");
        session.expiresIn(me.token_expires_in_seconds);
        established = true;
        setView({ name: "incidents" });
        setNotice(null);
        setSignedIn({ session, me });
        return null;
      } catch (error) {
        session.end("logout");
        return messageOf(error);
      }
    },
    [idleMs],
  );

  useEffect(() => {
    if (signedIn === null) return;
    const { session } = signedIn;
    const touch = () => {
      session.touch();
    };
    const check = () => {
      session.check();
    };
    // A page kept for the back button must not come back signed in, nor showing data.
    const leave = () => {
      flushSync(() => {
        session.end("left");
      });
    };
    const options = { capture: true, passive: true };
    for (const name of ACTIVITY) window.addEventListener(name, touch, options);
    document.addEventListener("visibilitychange", check);
    window.addEventListener("pagehide", leave);
    const timer = setInterval(check, CHECK_EVERY_MS);
    return () => {
      for (const name of ACTIVITY) window.removeEventListener(name, touch, options);
      document.removeEventListener("visibilitychange", check);
      window.removeEventListener("pagehide", leave);
      clearInterval(timer);
    };
  }, [signedIn]);

  if (signedIn === null) return <SignIn notice={notice} onToken={signIn} />;
  const { session, me } = signedIn;
  return (
    <>
      <header>
        <h1>HawkXDR</h1>
        <nav>
          {TABS.map((tab) => (
            <button
              type="button"
              key={tab.name}
              aria-current={view.name === tab.name ? "page" : undefined}
              onClick={() => {
                setView(tab);
              }}
            >
              {tab.name}
            </button>
          ))}
        </nav>
        <span className="who">
          <T value={me.name} /> (<T value={me.role} />)
        </span>
        <button
          type="button"
          onClick={() => {
            session.end("logout");
          }}
        >
          Sign out
        </button>
      </header>
      <main>
        <Page session={session} me={me} view={view} go={setView} />
      </main>
    </>
  );
}
