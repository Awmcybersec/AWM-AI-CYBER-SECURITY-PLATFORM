interface RateWindow {
  timestamps: number[];
}

declare global {
  var __awmRateLimits: Map<string, RateWindow> | undefined;
}

function getStore(): Map<string, RateWindow> {
  if (!globalThis.__awmRateLimits) {
    globalThis.__awmRateLimits = new Map<string, RateWindow>();
  }
  return globalThis.__awmRateLimits;
}

export function checkRateLimit(params: {
  key: string;
  limit: number;
  windowMs: number;
}): { allowed: boolean; remaining: number; retryAfterSeconds: number } {
  const store = getStore();
  const now = Date.now();
  const cutoff = now - params.windowMs;

  if (store.size > 4000) {
    for (const [k, win] of store.entries()) {
      win.timestamps = win.timestamps.filter((t) => t > cutoff);
      if (win.timestamps.length === 0) {
        store.delete(k);
      }
    }
  }

  const bucket = store.get(params.key) || { timestamps: [] };
  bucket.timestamps = bucket.timestamps.filter((t) => t > cutoff);

  if (bucket.timestamps.length >= params.limit) {
    const oldest = bucket.timestamps[0] || now;
    const retryAfterSeconds = Math.max(1, Math.ceil((oldest + params.windowMs - now) / 1000));
    store.set(params.key, bucket);
    return { allowed: false, remaining: 0, retryAfterSeconds };
  }

  bucket.timestamps.push(now);
  store.set(params.key, bucket);
  return {
    allowed: true,
    remaining: Math.max(0, params.limit - bucket.timestamps.length),
    retryAfterSeconds: 0,
  };
}
