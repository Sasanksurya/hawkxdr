import { useRef, useState, type SyntheticEvent } from "react";

import { isOperatorToken } from "../session";

export function SignIn(props: {
  notice: string | null;
  onToken: (token: string) => Promise<string | null>;
}) {
  // Uncontrolled, so the token is never part of the component's state.
  const input = useRef<HTMLInputElement>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  function submit(event: SyntheticEvent) {
    event.preventDefault();
    const field = input.current;
    if (field === null || busy) return;
    const token = field.value.trim();
    field.value = "";
    if (!isOperatorToken(token)) {
      setError("That is not an operator token.");
      return;
    }
    setBusy(true);
    setError(null);
    void props.onToken(token).then((failure) => {
      if (failure !== null) {
        setError(failure);
        setBusy(false);
      }
    });
  }

  return (
    <main className="signin">
      <h1>HawkXDR console</h1>
      {props.notice !== null && <p role="status">{props.notice}</p>}
      <form onSubmit={submit} autoComplete="off">
        {/* No name attribute: even a native submit could not put the token in a URL. */}
        <label>
          Operator token
          <input ref={input} type="password" autoComplete="off" spellCheck={false} />
        </label>
        <button type="submit" disabled={busy}>
          Sign in
        </button>
      </form>
      {error !== null && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
      <p className="note">
        The token is kept in memory only. Reloading the page or a time without activity signs you
        out.
      </p>
    </main>
  );
}
