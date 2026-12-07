import { getDb } from '@/lib/db';
import { decryptProviderSecret, encryptProviderSecret } from '@/lib/security/secret-keyring';

type ProxyQueueColumn = 'url' | 'headers_json' | 'body' | 'response_headers_json' | 'response_body';
const ENCRYPTED_PREFIX = 'AWM-PQ:v1:';

export function encodeProxyQueueValue(value: string): string {
  return `${ENCRYPTED_PREFIX}${encryptProviderSecret(value)}`;
}

export function decodeProxyQueueValue(value: string | null): string {
  if (value === null) return '';
  return value.startsWith(ENCRYPTED_PREFIX)
    ? decryptProviderSecret(value.slice(ENCRYPTED_PREFIX.length))
    : value;
}

export function readProxyQueueField(
  queueId: string,
  column: ProxyQueueColumn,
  storedValue: string | null
): string {
  const plaintext = decodeProxyQueueValue(storedValue);
  if (storedValue === null || plaintext !== storedValue) return plaintext;

  const encrypted = encodeProxyQueueValue(plaintext);
  getDb().prepare(`UPDATE proxy_queue SET ${column} = ? WHERE id = ?`).run(encrypted, queueId);
  return plaintext;
}
