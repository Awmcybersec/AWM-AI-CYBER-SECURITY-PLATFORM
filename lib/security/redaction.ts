const REDACTED = '[REDACTED]';
const SENSITIVE_KEY =
  /password|passwd|secret|token|credential|authorization|cookie|api[_-]?key|private[_-]?key|access[_-]?key|refresh[_-]?token|client[_-]?secret|jwk|jku|x5u|ssn|social.?security|card.?number|cvv|pin\b/i;
const SENSITIVE_ASSIGNMENT =
  /((?:password|passwd|secret|token|api[_-]?key|access[_-]?(?:key|token)|refresh[_-]?token|private[_-]?key|client[_-]?secret|authorization|cookie)[A-Za-z0-9_.-]*\s*[:=]\s*["']?)[^"'&,\s}]+/gi;
const BEARER_CREDENTIAL = /\b(Bearer\s+)[A-Za-z0-9._~+/-]+=*/gi;
const EMAIL_ADDRESS = /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi;
const SENSITIVE_QUERY_VALUE =
  /([?&](?:password|passwd|secret|token|api[_-]?key|access[_-]?(?:key|token)|refresh[_-]?token|private[_-]?key|client[_-]?secret|authorization|session[_-]?id|email|phone|mobile|address)=)[^&#\s]+/gi;
const SENSITIVE_PERSONAL_KEY =
  /email|e-?mail|phone|mobile|telephone|postal.?address|street.?address|home.?address|date.?of.?birth|dob|ssn|social.?security|passport/i;
const SENSITIVE_PERSONAL_ASSIGNMENT =
  /((?:email|e-?mail|phone|mobile|telephone|address|date[_-]?of[_-]?birth|dob|ssn|social[_-]?security|passport)[A-Za-z0-9_.-]*\s*[:=]\s*["']?)[^"'&,\s}]+/gi;

export interface RedactionOptions {
  includePersonalData?: boolean;
}

function isSensitiveKey(key: string): boolean {
  if (/(?:^|[_-])(?:status|count|type|name|id|present|enabled|valid|required)$/i.test(key)) return false;
  return SENSITIVE_KEY.test(key);
}

function redactInlineSecrets(text: string, options: RedactionOptions = {}): string {
  const redacted = text
    .replace(BEARER_CREDENTIAL, `$1${REDACTED}`)
    .replace(SENSITIVE_ASSIGNMENT, `$1${REDACTED}`)
    .replace(SENSITIVE_QUERY_VALUE, `$1${REDACTED}`);
  return options.includePersonalData
    ? redacted.replace(SENSITIVE_PERSONAL_ASSIGNMENT, `$1${REDACTED}`).replace(EMAIL_ADDRESS, REDACTED)
    : redacted;
}

function redactString(text: string, options: RedactionOptions = {}): string {
  try {
    return JSON.stringify(redactStructure(JSON.parse(text), options));
  } catch {
    return redactInlineSecrets(text, options);
  }
}

function redactStructure(value: unknown, options: RedactionOptions = {}): unknown {
  if (Array.isArray(value)) return value.map((item) => redactStructure(item, options));
  if (value && typeof value === 'object') {
    const result: Record<string, unknown> = {};
    for (const [key, nested] of Object.entries(value)) {
      const personalValue =
        options.includePersonalData &&
        SENSITIVE_PERSONAL_KEY.test(key) &&
        typeof nested !== 'boolean' &&
        typeof nested !== 'number';
      result[key] = isSensitiveKey(key) || personalValue ? REDACTED : redactStructure(nested, options);
    }
    return result;
  }
  return typeof value === 'string' ? redactString(value, options) : value;
}

export function redactSensitiveRecord<T extends Record<string, unknown>>(
  value: T,
  options: RedactionOptions = {}
): T {
  return redactStructure(value, options) as T;
}

export function redactSensitiveData<T>(value: T, options: RedactionOptions = {}): T {
  return redactStructure(value, options) as T;
}

export function redactSensitiveText(text: string, options: RedactionOptions = {}): string {
  return redactString(text, options);
}

export function redactSensitiveUrl(rawUrl: string, options: RedactionOptions = {}): string {
  try {
    const url = new URL(rawUrl);
    if (url.username) url.username = REDACTED;
    if (url.password) url.password = REDACTED;
    for (const key of url.searchParams.keys()) {
      if (isSensitiveKey(key) || (options.includePersonalData && SENSITIVE_PERSONAL_KEY.test(key))) {
        url.searchParams.set(key, REDACTED);
      }
    }
    return url.toString();
  } catch {
    return redactInlineSecrets(rawUrl, options);
  }
}

export function redactSensitiveHeaders(
  headers: Record<string, string>
): Record<string, string> {
  const result: Record<string, string> = {};
  for (const [key, value] of Object.entries(headers)) {
    result[key] = isSensitiveKey(key) ? REDACTED : redactSensitiveText(value);
  }
  return result;
}
