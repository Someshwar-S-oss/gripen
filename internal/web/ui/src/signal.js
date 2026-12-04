// A tiny observable value with a Preact hook. Enough for toasts and the router.
import { useEffect, useState } from "preact/hooks";

export function signal(value) {
  const subs = new Set();
  return {
    get: () => value,
    set(v) { value = v; subs.forEach((f) => f(v)); },
    use() {
      const [v, setV] = useState(value);
      useEffect(() => { subs.add(setV); setV(value); return () => subs.delete(setV); }, []);
      return v;
    },
  };
}
