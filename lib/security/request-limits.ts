export function getContentLengthError(
  req: Request,
  maxBytes: number,
  label: string
): string | null {
  const raw = req.headers.get('content-length');
  if (!raw) return null;
  const length = Number(raw);
  if (!Number.isSafeInteger(length) || length < 0) {
    return `Invalid ${label} request content length.`;
  }
  if (length > maxBytes) {
    const mb = maxBytes / (1024 * 1024);
    const display = Number.isInteger(mb) ? `${mb}MB` : `${(mb).toFixed(2)}MB`;
    return `${label} request exceeds the ${display} limit.`;
  }
  return null;
}
