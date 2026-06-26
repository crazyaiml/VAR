import { useState, useEffect, useCallback, useRef } from "react";

const ACTIVE_STATUSES = new Set([
  "ANALYZING", "PLANNING", "IN_PROGRESS", "VALIDATING",
]);

export function usePolling<T>(
  fn: () => Promise<T>,
  intervalMs = 3000,
  deps: unknown[] = []
) {
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const timerRef = useRef<ReturnType<typeof setInterval> | null>(null);

  const fetch = useCallback(async () => {
    try {
      const result = await fn();
      setData(result);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);

  useEffect(() => {
    fetch();
    timerRef.current = setInterval(fetch, intervalMs);
    return () => { if (timerRef.current) clearInterval(timerRef.current); };
  }, [fetch, intervalMs]);

  const refresh = useCallback(() => { fetch(); }, [fetch]);

  return { data, loading, error, refresh };
}

export function useCampaignPolling<T>(
  fn: () => Promise<T>,
  status: string | undefined,
  deps: unknown[] = []
) {
  const isActive = status ? ACTIVE_STATUSES.has(status) : false;
  return usePolling(fn, isActive ? 2500 : 15000, deps);
}
