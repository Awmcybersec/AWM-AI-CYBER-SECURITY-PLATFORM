import { logger } from '@/lib/logger';

const SAFE_CLIENT_PATTERNS = [
  /authorized/i,
  /authorization/i,
  /approval/i,
  /scope/i,
  /metadata/i,
  /private or loopback/i,
  /dns rebinding/i,
  /protocol/i,
  /invalid url/i,
  /invalid regular expression/i,
  /redos/i,
  /too large/i,
  /exceeds/i,
  /traversal/i,
  /zip bomb/i,
  /wordlist/i,
  /provide/i,
  /cannot be empty/i,
  /not found/i,
  /already resolved/i,
  /disabled/i,
  /not configured/i,
  /cancelled/i,
  /concurrency limit/i,
  /invalid jwt/i,
  /failed to base64url/i,
  /no dependencies/i,
  /invalid input/i,
  /invalid port/i,
  /invalid target/i,
  /required/i,
  /must be/i,
  /unsupported/i,
  /template/i,
  /yaml/i,
  /manifest/i,
  /dockerfile/i,
  /hostname/i,
  /websocket/i,
  /fuzz/i,
  /parameter/i,
  /no files/i,
  /target is/i,
  /not installed/i,
  /stopped/i,
  /runtime/i,
  /exited with code/i,
];

export function toSafePublicError(err: unknown, fallbackMessage: string, contextEvent?: string): string {
  const raw = err instanceof Error ? err.message : String(err || '');
  if (contextEvent) {
    logger.warn(contextEvent, { error: raw });
  }

  if (/sqlite|enoent|econnrefused|eaddrinuse|\/app\/|\/tmp\/|\\src\\|at\s+\w+\s+\(/i.test(raw)) {
    return fallbackMessage;
  }

  if (raw && SAFE_CLIENT_PATTERNS.some((rx) => rx.test(raw))) {
    return raw.slice(0, 300);
  }

  return fallbackMessage;
}
