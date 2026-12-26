import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from "react";
import { ApiError } from "./api/client";

export interface Loaded<T> {
  data: T | undefined;
  error: string | undefined;
  reload: () => void;
}

export const message = (error: unknown): string =>
  error instanceof ApiError ? error.message : "Something went wrong in this page.";

/**
 * Load data, and load it again every `every(data)` milliseconds until that is null.
 * `load` must be stable: wrap it in useCallback when it depends on something.
 */
export function useLoaded<T>(
  load: () => Promise<T>,
  every: (data: T | undefined) => number | null = () => null,
): Loaded<T> {
  const [data, setData] = useState<T>();
  const [error, setError] = useState<string>();
  const [round, setRound] = useState(0);
  const interval = useRef(every);
  interval.current = every;

  useEffect(() => {
    let current = true;
    let timer: number | undefined;
    const next = (latest: T | undefined) => {
      const wait = interval.current(latest);
      if (current && wait !== null) timer = window.setTimeout(run, wait);
    };
    const run = () =>
      load().then(
        (result) => {
          if (!current) return;
          setData(result);
          setError(undefined);
          next(result);
        },
        (reason: unknown) => {
          if (!current) return;
          setError(message(reason));
          next(undefined);
        },
      );
    void run();
    return () => {
      current = false;
      window.clearTimeout(timer);
    };
  }, [load, round]);

  return { data, error, reload: useCallback(() => setRound((r) => r + 1), []) };
}

/** Run something the user asked for, keeping track of "busy" and the error to show. */
export function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const run = useCallback(async (action: () => Promise<void>) => {
    setBusy(true);
    setError(undefined);
    try {
      await action();
    } catch (reason) {
      setError(message(reason));
    } finally {
      setBusy(false);
    }
  }, []);
  return { busy, error, run };
}

const onHashChange = (listener: () => void) => {
  window.addEventListener("hashchange", listener);
  return () => window.removeEventListener("hashchange", listener);
};

/** The path after "#", for example "/scans/<id>". */
export const useRoute = (): string =>
  useSyncExternalStore(onHashChange, () => window.location.hash.slice(1) || "/");

export const openScan = (id: string) => {
  window.location.hash = `/scans/${id}`;
};
