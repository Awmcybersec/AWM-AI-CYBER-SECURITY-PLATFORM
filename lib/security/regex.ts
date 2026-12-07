const MAX_REGEX_LENGTH = 256;
const MAX_REGEX_INPUT = 65536;

// Rejects classic catastrophic backtracking constructs like (a+)+, ([a-z]+)*, (.*)+
const NESTED_QUANTIFIER_PATTERN = /(\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\))[+*{]/;

export function compileSafeRegex(pattern: string, flags = 'i'): RegExp {
  const trimmed = String(pattern || '');
  if (!trimmed) {
    throw new Error('Regular expression cannot be empty.');
  }
  if (trimmed.length > MAX_REGEX_LENGTH) {
    throw new Error(`Regular expression exceeds maximum length of ${MAX_REGEX_LENGTH} characters.`);
  }
  if (NESTED_QUANTIFIER_PATTERN.test(trimmed)) {
    throw new Error('Unsafe regular expression blocked (nested quantifiers risk ReDoS).');
  }
  try {
    return new RegExp(trimmed, flags);
  } catch {
    throw new Error('Invalid regular expression syntax.');
  }
}

export function safeRegexTest(rx: RegExp, input: string): boolean {
  const bounded = input.length > MAX_REGEX_INPUT ? input.slice(0, MAX_REGEX_INPUT) : input;
  if (rx.global) rx.lastIndex = 0;
  return rx.test(bounded);
}
