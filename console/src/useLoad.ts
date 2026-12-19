import { useCallback, useEffect, useRef, useState } from "react";

import { messageOf } from "./api";
import type { Session } from "./session";

interface Loaded<V> {
  data: V | null;
  error: string | null;
  loading: boolean;
  reload: () => void;
}

/** Read one path, again on `reload`. An answer to an older request is dropped. */
export function useLoad<V>(session: Session, path: string): Loaded<V> {
  const [turn, setTurn] = useState(0);
  const key = `${path}#${turn}`;
  const [state, setState] = useState<{ key: string; data: V | null; error: string | null }>({
    key: "",
    data: null,
    error: null,
  });
  useEffect(() => {
    let current = true;
    session.get<V>(path).then(
      (data) => {
        if (current) setState({ key, data, error: null });
      },
      (error: unknown) => {
        if (current) setState({ key, data: null, error: messageOf(error) });
      },
    );
    return () => {
      current = false;
    };
  }, [session, path, key]);
  const reload = useCallback(() => {
    setTurn((value) => value + 1);
  }, []);
  const fresh = state.key === key;
  return {
    data: fresh ? state.data : null,
    error: fresh ? state.error : null,
    loading: !fresh,
    reload,
  };
}

interface Pages<R> {
  rows: R[];
  error: string | null;
  loading: boolean;
  more: (() => void) | null;
  reload: () => void;
}

/** Read a list page by page: `name` is both the path and the answer's key. */
export function usePages<R>(session: Session, name: string, filters: string): Pages<R> {
  const path = `${name}?limit=50${filters}`;
  const [turn, setTurn] = useState(0);
  const key = `${path}#${turn}`;
  const current = useRef(key);
  const [state, setState] = useState<{
    key: string;
    rows: R[];
    next: string | null;
    error: string | null;
    busy: boolean;
  }>({ key: "", rows: [], next: null, error: null, busy: false });

  const fetchPage = useCallback(
    (cursor: string | null, before: R[]) => {
      const url = cursor === null ? path : `${path}&cursor=${encodeURIComponent(cursor)}`;
      session.get<Record<string, unknown>>(url).then(
        (body) => {
          if (current.current !== key) return;
          const rows = [...before, ...(body[name] as R[])];
          const next = body["next_cursor"] as string | null;
          setState({ key, rows, next, error: null, busy: false });
        },
        (error: unknown) => {
          if (current.current !== key) return;
          setState({ key, rows: before, next: cursor, error: messageOf(error), busy: false });
        },
      );
    },
    [session, path, key, name],
  );

  useEffect(() => {
    current.current = key;
    fetchPage(null, []);
  }, [fetchPage, key]);

  const fresh = state.key === key;
  const { next, rows, busy } = state;
  return {
    rows: fresh ? rows : [],
    error: fresh ? state.error : null,
    loading: !fresh || busy,
    more:
      fresh && next !== null && !busy
        ? () => {
            setState((value) => ({ ...value, busy: true }));
            fetchPage(next, rows);
          }
        : null,
    reload: () => {
      setTurn((value) => value + 1);
    },
  };
}
