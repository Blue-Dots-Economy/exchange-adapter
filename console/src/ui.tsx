import { useCallback, useEffect, useState } from 'react';
import { packLabel } from './api';

// useLoad runs load on mount and on reload(); data, error and loading follow it.
export function useLoad<T>(load: () => Promise<T>, deps: unknown[]) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const run = useCallback(load, deps);
  const reload = useCallback(() => {
    setLoading(true);
    setError(null);
    run()
      .then(setData)
      .catch((e: Error) => setError(e.message))
      .finally(() => setLoading(false));
  }, [run]);
  useEffect(reload, [reload]);
  return { data, error, loading, reload };
}

// useAction runs one Operator action at a time and keeps its error.
export function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const run = useCallback(async (fn: () => Promise<unknown>) => {
    setBusy(true);
    setError(null);
    try {
      await fn();
      return true;
    } catch (e) {
      setError((e as Error).message);
      return false;
    } finally {
      setBusy(false);
    }
  }, []);
  return { busy, error, run, setError };
}

export function Status({ value }: { value: string }) {
  return <span className={`badge badge-${value}`}>{value}</span>;
}

export function ErrorNote({ message }: { message: string | null }) {
  return message ? (
    <p role="alert" className="error">
      {message}
    </p>
  ) : null;
}

export function Pack({ url }: { url: string }) {
  return (
    <code title={url} className="pack">
      {packLabel(url)}
    </code>
  );
}

export function Packs({ urls }: { urls: string[] }) {
  if (urls.length === 0) return <span className="muted">none</span>;
  return (
    <span className="packs">
      {urls.map((u) => (
        <Pack key={u} url={u} />
      ))}
    </span>
  );
}

export function When({ at }: { at?: string }) {
  if (!at) return <span className="muted">-</span>;
  const d = new Date(at);
  return <time dateTime={at}>{Number.isNaN(d.getTime()) ? at : d.toLocaleString()}</time>;
}
