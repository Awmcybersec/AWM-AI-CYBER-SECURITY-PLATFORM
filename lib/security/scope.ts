import dns from 'node:dns/promises';
import net from 'node:net';
import { getDb } from '@/lib/db';
import type { ApprovalRecord, AssetRecord, EngineId } from '@/lib/types';

export interface ScopeValidationResult {
  allowed: boolean;
  reason?: string;
  asset?: AssetRecord;
  approval?: ApprovalRecord;
  isLocalFixture?: boolean;
}

const BLOCKED_METADATA_HOSTS = new Set([
  '169.254.169.254',
  'metadata.google.internal',
  'metadata.goog',
  'metadata.azure.internal',
  '100.100.100.200',
  '169.254.170.2',
  'fd00:ec2::254',
]);

function intToIpv4(num: number): string {
  return [
    (num >>> 24) & 0xff,
    (num >>> 16) & 0xff,
    (num >>> 8) & 0xff,
    num & 0xff,
  ].join('.');
}

function parseNonStandardIpv4Token(token: string): number | null {
  if (/^0x[0-9a-f]+$/i.test(token)) {
    const val = Number.parseInt(token, 16);
    return val >= 0 && val <= 0xffffffff ? val : null;
  }
  if (/^0[0-7]+$/.test(token) && token.length > 1) {
    const val = Number.parseInt(token, 8);
    return val >= 0 && val <= 0xffffffff ? val : null;
  }
  if (/^\d+$/.test(token)) {
    const val = Number.parseInt(token, 10);
    return val >= 0 && val <= 0xffffffff ? val : null;
  }
  return null;
}

export function normalizeIpLiteral(rawHost: string): string | null {
  const stripped = rawHost.trim().replace(/^\[|\]$/g, '').split('%')[0].toLowerCase();
  if (!stripped) return null;

  if (net.isIPv4(stripped)) return stripped;

  if (net.isIPv6(stripped)) {
    const v4MappedDotted = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(stripped);
    if (v4MappedDotted && net.isIPv4(v4MappedDotted[1])) {
      return v4MappedDotted[1];
    }
    const v4MappedHex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(stripped);
    if (v4MappedHex) {
      const hi = Number.parseInt(v4MappedHex[1], 16);
      const lo = Number.parseInt(v4MappedHex[2], 16);
      return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
    }
    return stripped;
  }

  const singleNum = parseNonStandardIpv4Token(stripped);
  if (singleNum !== null) {
    return intToIpv4(singleNum);
  }

  const parts = stripped.split('.');
  if (parts.length >= 2 && parts.length <= 4 && parts.every((p) => parseNonStandardIpv4Token(p) !== null)) {
    const nums = parts.map((p) => parseNonStandardIpv4Token(p)!);
    if (parts.length === 2 && nums[0] <= 255 && nums[1] <= 0xffffff) {
      return intToIpv4(((nums[0] << 24) | nums[1]) >>> 0);
    }
    if (parts.length === 3 && nums[0] <= 255 && nums[1] <= 255 && nums[2] <= 0xffff) {
      return intToIpv4(((nums[0] << 24) | (nums[1] << 16) | nums[2]) >>> 0);
    }
    if (parts.length === 4 && nums.every((n) => n <= 255)) {
      return nums.join('.');
    }
  }

  return null;
}

export function isPrivateOrLinkLocalIp(rawIp: string): boolean {
  const normalized = normalizeIpLiteral(rawIp);
  if (!normalized) return false;

  if (net.isIPv6(normalized)) {
    const v6 = normalized.toLowerCase();
    if (v6 === '::' || v6 === '::1' || v6 === '0:0:0:0:0:0:0:1' || v6 === '0:0:0:0:0:0:0:0') {
      return true;
    }
    if (
      v6.startsWith('fe8') ||
      v6.startsWith('fe9') ||
      v6.startsWith('fea') ||
      v6.startsWith('feb') ||
      v6.startsWith('fc') ||
      v6.startsWith('fd') ||
      v6.startsWith('ff')
    ) {
      return true;
    }
    return false;
  }

  const parts = normalized.split('.').map((n) => Number(n));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return false;
  const [a, b, c] = parts;
  if (a === 0) return true;
  if (a === 10) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && c === 0) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a >= 224) return true;
  return false;
}

export function isLocalFixtureUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    const normHost = normalizeIpLiteral(parsed.hostname) || parsed.hostname.toLowerCase();
    const isLocalHost =
      normHost === '127.0.0.1' ||
      normHost === 'localhost' ||
      normHost === '::1';
    const port = parsed.port || (parsed.protocol === 'https:' ? '443' : '80');
    const activePort = process.env.PORT || '3000';
    return isLocalHost && (port === '3000' || port === activePort) && parsed.pathname.startsWith('/api/fixtures');
  } catch {
    return false;
  }
}

export function validateUrlSafety(rawUrl: string): { valid: boolean; parsed?: URL; error?: string } {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { valid: false, error: 'Invalid URL format.' };
  }

  if (!['http:', 'https:', 'ws:', 'wss:'].includes(parsed.protocol)) {
    return { valid: false, error: `Disallowed URL protocol: ${parsed.protocol}` };
  }

  const hostLower = parsed.hostname.toLowerCase();
  const normalizedIp = normalizeIpLiteral(hostLower);
  if (
    BLOCKED_METADATA_HOSTS.has(hostLower) ||
    (normalizedIp && BLOCKED_METADATA_HOSTS.has(normalizedIp)) ||
    normalizedIp === '169.254.169.254' ||
    normalizedIp === '169.254.170.2' ||
    normalizedIp === '100.100.100.200'
  ) {
    return { valid: false, error: 'Cloud metadata addresses are strictly blocked.' };
  }

  return { valid: true, parsed };
}

function extractHostAndPath(targetHostOrUrl: string): {
  host: string;
  normalizedIp: string | null;
  path: string;
} {
  try {
    const u = new URL(targetHostOrUrl);
    const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    return {
      host,
      normalizedIp: normalizeIpLiteral(host),
      path: u.pathname.toLowerCase(),
    };
  } catch {
    const bare = targetHostOrUrl
      .trim()
      .replace(/^\[([^\]]+)\](:\d+)?$/, '$1')
      .split('/')[0]
      .split(':')[0]
      .toLowerCase();
    return {
      host: bare,
      normalizedIp: normalizeIpLiteral(bare),
      path: '/',
    };
  }
}

function matchesScopePattern(
  targetHostOrUrl: string,
  patternsCsv: string,
  assetTargetValue?: string
): boolean {
  const patterns = patternsCsv
    .split(',')
    .map((p) => p.trim().toLowerCase())
    .filter(Boolean);

  if (patterns.length === 0) return false;

  const target = extractHostAndPath(targetHostOrUrl);
  if (!target.host) return false;

  const hostPatterns = patterns.filter((p) => !p.startsWith('/'));
  const pathPatterns = patterns.filter((p) => p.startsWith('/'));

  let hostMatched = false;

  for (const pattern of hostPatterns) {
    if (pattern.startsWith('*.')) {
      const domain = pattern.slice(2);
      if (domain && (target.host === domain || target.host.endsWith(`.${domain}`))) {
        hostMatched = true;
        break;
      }
    } else {
      const patIp = normalizeIpLiteral(pattern);
      if (target.normalizedIp && patIp && target.normalizedIp === patIp) {
        hostMatched = true;
        break;
      }
      if (target.host === pattern) {
        hostMatched = true;
        break;
      }
    }
  }

  if (!hostMatched && assetTargetValue) {
    const assetHost = extractHostAndPath(assetTargetValue);
    if (
      assetHost.host === target.host ||
      (assetHost.normalizedIp && target.normalizedIp && assetHost.normalizedIp === target.normalizedIp)
    ) {
      hostMatched = true;
    }
  }

  if (!hostMatched) return false;

  if (pathPatterns.length > 0 && targetHostOrUrl.includes('://')) {
    const matchedPath = pathPatterns.some((pattern) => {
      const prefix = pattern.replace(/\*+$/, '');
      return target.path.startsWith(prefix);
    });
    if (!matchedPath && (target.normalizedIp === '127.0.0.1' || target.host === 'localhost')) {
      return false;
    }
  }

  return true;
}

export async function validateResolvedAddressSafety(
  hostOrUrl: string,
  options?: { allowLocalFixture?: boolean }
): Promise<{ safe: boolean; resolvedIps: string[]; error?: string }> {
  const { host, normalizedIp } = extractHostAndPath(hostOrUrl);
  if (!host) {
    return { safe: false, resolvedIps: [], error: 'Empty target host.' };
  }

  if (BLOCKED_METADATA_HOSTS.has(host) || (normalizedIp && BLOCKED_METADATA_HOSTS.has(normalizedIp))) {
    return { safe: false, resolvedIps: [], error: 'Cloud metadata addresses are strictly blocked.' };
  }

  if (normalizedIp) {
    if (isPrivateOrLinkLocalIp(normalizedIp) && !options?.allowLocalFixture) {
      return {
        safe: false,
        resolvedIps: [normalizedIp],
        error: 'Private, loopback, or link-local IP addresses are restricted to authorized local_fixture targets.',
      };
    }
    return { safe: true, resolvedIps: [normalizedIp] };
  }

  if (host === 'localhost') {
    if (!options?.allowLocalFixture) {
      return {
        safe: false,
        resolvedIps: ['127.0.0.1'],
        error: 'Localhost scanning is restricted to authorized local_fixture targets.',
      };
    }
    return { safe: true, resolvedIps: ['127.0.0.1'] };
  }

  try {
    const records = await dns.lookup(host, { all: true, verbatim: true });
    const ips = records.map((r) => normalizeIpLiteral(r.address) || r.address);
    for (const ip of ips) {
      if (BLOCKED_METADATA_HOSTS.has(ip) || ip === '169.254.169.254') {
        return { safe: false, resolvedIps: ips, error: 'DNS resolution points to blocked metadata endpoint.' };
      }
      if (isPrivateOrLinkLocalIp(ip) && !options?.allowLocalFixture) {
        return {
          safe: false,
          resolvedIps: ips,
          error: `DNS rebinding defense blocked target "${host}" resolving to private/internal IP (${ip}).`,
        };
      }
    }
    return { safe: true, resolvedIps: ips };
  } catch {
    return { safe: true, resolvedIps: [] };
  }
}

export function validateExecutionScope(params: {
  target: string;
  engineId: EngineId;
  requiresActiveApproval: boolean;
  assetId?: string | null;
  approvalId?: string | null;
  organizationId?: string | null;
}): ScopeValidationResult {
  const db = getDb();
  const { target, engineId, requiresActiveApproval, assetId, approvalId, organizationId } = params;

  const isFixture = isLocalFixtureUrl(target);
  const urlCheck = target.includes('://') ? validateUrlSafety(target) : null;

  if (urlCheck && !urlCheck.valid) {
    return { allowed: false, reason: urlCheck.error };
  }

  const targetMeta = extractHostAndPath(target);
  if (
    BLOCKED_METADATA_HOSTS.has(targetMeta.host) ||
    (targetMeta.normalizedIp && BLOCKED_METADATA_HOSTS.has(targetMeta.normalizedIp))
  ) {
    return { allowed: false, reason: 'Cloud metadata endpoints are strictly blocked.' };
  }

  let asset: (AssetRecord & { organization_id?: string | null }) | undefined;
  if (assetId) {
    asset = db.prepare('SELECT * FROM assets WHERE id = ?').get(assetId) as
      | (AssetRecord & { organization_id?: string | null })
      | undefined;
    if (!asset) {
      return {
        allowed: false,
        reason: `Asset "${assetId}" was not found in the AWM Asset Registry.`,
      };
    }
    if (asset && organizationId && (asset.organization_id || 'org-legacy-unassigned') !== organizationId) {
      return {
        allowed: false,
        reason: 'Cross-organization tenant isolation blocks scanning an asset owned by another organization.',
      };
    }
  }
  if (!asset) {
    const authorizedAssets = organizationId
      ? (db
          .prepare("SELECT * FROM assets WHERE authorization_status = 'authorized' AND organization_id = ?")
          .all(organizationId) as Array<AssetRecord & { organization_id?: string | null }>)
      : (db
          .prepare("SELECT * FROM assets WHERE authorization_status = 'authorized'")
          .all() as Array<AssetRecord & { organization_id?: string | null }>);

    asset = authorizedAssets.find((a) => {
      if (a.target_value.toLowerCase() === target.toLowerCase()) return true;
      return matchesScopePattern(target, a.authorized_scope_patterns, a.target_value);
    });
  }

  if (!asset) {
    return {
      allowed: false,
      reason:
        'Target is not covered by any authorized asset in your organization Asset Registry. Register and authorize the target scope first.',
    };
  }

  if (organizationId && (asset.organization_id || 'org-legacy-unassigned') !== organizationId) {
    return {
      allowed: false,
      reason: 'Cross-organization tenant isolation blocks access to another tenant asset.',
    };
  }

  if (asset.authorization_status !== 'authorized') {
    return {
      allowed: false,
      reason: `Asset "${asset.name}" has authorization status "${asset.authorization_status}". Only authorized assets may be scanned.`,
    };
  }

  if (
    !isFixture &&
    targetMeta.normalizedIp &&
    isPrivateOrLinkLocalIp(targetMeta.normalizedIp) &&
    asset.environment !== 'local_fixture'
  ) {
    return {
      allowed: false,
      reason: 'Private or loopback IP scanning is restricted to authorized local_fixture assets.',
    };
  }

  if (
    !isFixture &&
    !matchesScopePattern(target, asset.authorized_scope_patterns, asset.target_value) &&
    asset.target_value.toLowerCase() !== target.toLowerCase()
  ) {
    return {
      allowed: false,
      reason: `Target "${target}" falls outside authorized scope patterns (${asset.authorized_scope_patterns}).`,
    };
  }

  if (requiresActiveApproval) {
    const effectiveOrgId = organizationId || asset.organization_id || null;
    let approval: (ApprovalRecord & { organization_id?: string | null }) | undefined;
    if (approvalId) {
      approval = db
        .prepare(
          `SELECT * FROM approvals
           WHERE id = ? AND asset_id = ? AND engine_id = ? AND status = 'approved'`
        )
        .get(approvalId, asset.id, engineId) as (ApprovalRecord & { organization_id?: string | null }) | undefined;
      if (approval && effectiveOrgId && approval.organization_id && approval.organization_id !== effectiveOrgId) {
        approval = undefined;
      }
    } else if (effectiveOrgId) {
      approval = db
        .prepare(
          `SELECT * FROM approvals
           WHERE asset_id = ? AND engine_id = ? AND organization_id = ? AND status = 'approved'
           ORDER BY decided_at DESC LIMIT 1`
        )
        .get(asset.id, engineId, effectiveOrgId) as (ApprovalRecord & { organization_id?: string | null }) | undefined;
    } else {
      approval = db
        .prepare(
          `SELECT * FROM approvals
           WHERE asset_id = ? AND engine_id = ? AND status = 'approved'
           ORDER BY decided_at DESC LIMIT 1`
        )
        .get(asset.id, engineId) as (ApprovalRecord & { organization_id?: string | null }) | undefined;
    }

    if (!approval) {
      return {
        allowed: false,
        asset,
        reason: `Active test for "${engineId}" requires an approved Human Approval record on asset "${asset.name}". Submit or approve the authorization request first.`,
      };
    }

    if (approval.expires_at && new Date(approval.expires_at).getTime() <= Date.now()) {
      return {
        allowed: false,
        asset,
        reason: 'The Human Approval authorization for this asset has expired.',
      };
    }

    return { allowed: true, asset, approval, isLocalFixture: isFixture || asset.environment === 'local_fixture' };
  }

  return { allowed: true, asset, isLocalFixture: isFixture || asset.environment === 'local_fixture' };
}
