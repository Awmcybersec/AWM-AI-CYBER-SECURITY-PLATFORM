import crypto from 'node:crypto';
import { getDb } from '@/lib/db';
import type {
  AssetRecord,
  Severity,
  SocCollectorRecord,
  SocEventRecord,
  SocIocRecord,
  SocSourceType,
} from '@/lib/types';

export interface RawIngestEventInput {
  collectorId?: string;
  engagementId?: string;
  organizationId?: string;
  departmentId?: string | null;
  sourceType?: SocSourceType;
  rawLog: string | Record<string, unknown>;
  timestamp?: string;
  isTestData?: boolean;
}

export interface NormalizedFields {
  event_format: string;
  source_type: SocSourceType;
  timestamp: string;
  severity: Severity;
  host: string | null;
  user_name: string | null;
  src_ip: string | null;
  dst_ip: string | null;
  dst_port: number | null;
  domain: string | null;
  url: string | null;
  process_name: string | null;
  command_line: string | null;
  parent_process: string | null;
  action: string | null;
  outcome: string | null;
  category: string;
  mitre_tactic: string | null;
  mitre_technique: string | null;
  metadata: Record<string, unknown>;
}

const IP_REGEX = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
const SHA256_REGEX = /\b[a-f0-9]{64}\b/gi;
const URL_REGEX = /\bhttps?:\/\/[^\s"'<>]+/gi;
const DOMAIN_REGEX = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|gov|edu|local|internal|invalid|xyz|top|info|biz|co|uk|de|ru|cn)\b/gi;

function extractXmlTag(xml: string, tag: string): string | null {
  const m = xml.match(new RegExp(`<${tag}[^>]*>([^<]{1,512})</${tag}>`, 'i'));
  return m ? m[1].trim() : null;
}

function extractXmlDataField(xml: string, name: string): string | null {
  const m = xml.match(new RegExp(`<Data\\s+Name=["']${name}["'][^>]*>([^<]{0,1024})</Data>`, 'i'));
  return m ? m[1].trim() : null;
}

function extractKv(line: string, keys: string[]): string | null {
  for (const key of keys) {
    const quoted = line.match(new RegExp(`\\b${key}=(?:"([^"]{1,512})"|'([^']{1,512})'|([^\\s,;]{1,512}))`, 'i'));
    if (quoted) {
      return (quoted[1] || quoted[2] || quoted[3] || '').trim();
    }
  }
  return null;
}

function safeIsoTimestamp(candidate?: string | null): string {
  if (!candidate) return new Date().toISOString();
  const parsed = Date.parse(candidate);
  if (Number.isNaN(parsed)) return new Date().toISOString();
  return new Date(parsed).toISOString();
}

export function parseAndNormalizeLog(input: RawIngestEventInput): {
  rawLogString: string;
  normalized: NormalizedFields;
} {
  const defaultSource: SocSourceType = input.sourceType || 'json_stream';
  let rawLogString = '';
  let obj: Record<string, unknown> | null = null;

  if (typeof input.rawLog === 'string') {
    rawLogString = input.rawLog.trim().slice(0, 16000);
    if (rawLogString.startsWith('{') && rawLogString.endsWith('}')) {
      try {
        const parsed = JSON.parse(rawLogString);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          obj = parsed as Record<string, unknown>;
        }
      } catch {
        obj = null;
      }
    }
  } else if (input.rawLog && typeof input.rawLog === 'object') {
    obj = input.rawLog;
    rawLogString = JSON.stringify(input.rawLog).slice(0, 16000);
  }

  if (obj) {
    const eventId = String(obj.EventID ?? obj.eventId ?? obj.event_id ?? '');
    const sourceType: SocSourceType =
      (obj.source_type as SocSourceType) ||
      (obj.kind === 'Event' || obj.apiVersion?.toString().includes('audit.k8s.io')
        ? 'kubernetes'
        : obj.eventSource
          ? 'cloud_audit'
          : eventId
            ? 'windows_event'
            : defaultSource);

    const host =
      String(obj.host || obj.Computer || obj.hostname || obj.node || '') || null;
    const user_name =
      String(
        obj.user_name ||
          obj.user ||
          obj.TargetUserName ||
          obj.SubjectUserName ||
          (obj.userIdentity && typeof obj.userIdentity === 'object'
            ? (obj.userIdentity as Record<string, unknown>).userName || ''
            : '') ||
          ''
      ) || null;
    const src_ip =
      String(obj.src_ip || obj.sourceIp || obj.IpAddress || obj.sourceIPAddress || obj.client_ip || '') || null;
    const dst_ip = String(obj.dst_ip || obj.destIp || obj.DestinationIp || '') || null;
    const dst_portRaw = Number(obj.dst_port ?? obj.DestinationPort ?? obj.port ?? 0);
    const dst_port = Number.isFinite(dst_portRaw) && dst_portRaw > 0 ? dst_portRaw : null;
    const domain = String(obj.domain || obj.query || obj.QueryName || '') || null;
    const url = String(obj.url || obj.requestUri || obj.uri || '') || null;
    const process_name = String(obj.process_name || obj.Image || obj.process || '') || null;
    const command_line = String(obj.command_line || obj.CommandLine || obj.cmd || '') || null;
    const parent_process = String(obj.parent_process || obj.ParentImage || '') || null;
    const action = String(obj.action || obj.eventName || obj.verb || (eventId ? `event_${eventId}` : 'security_event'));
    const outcome = String(obj.outcome || obj.status || obj.result || '').toLowerCase() || null;

    let category = String(obj.category || 'general');
    let severity: Severity = (['critical', 'high', 'medium', 'low', 'info'].includes(String(obj.severity).toLowerCase())
      ? String(obj.severity).toLowerCase()
      : 'info') as Severity;

    if (eventId === '4625') {
      category = 'authentication';
      severity = 'medium';
    } else if (eventId === '4624') {
      category = 'authentication';
      severity = 'info';
    } else if (eventId === '4688' || eventId === '1') {
      category = 'process_execution';
      severity = 'medium';
    } else if (eventId === '4720') {
      category = 'account_management';
      severity = 'high';
    } else if (eventId === '1102') {
      category = 'audit_tampering';
      severity = 'high';
    }

    return {
      rawLogString,
      normalized: {
        event_format: 'json',
        source_type: sourceType,
        timestamp: safeIsoTimestamp(String(obj.timestamp || obj.eventTime || input.timestamp || '')),
        severity,
        host,
        user_name,
        src_ip,
        dst_ip,
        dst_port,
        domain,
        url,
        process_name,
        command_line,
        parent_process,
        action,
        outcome: outcome || (eventId === '4625' ? 'failure' : eventId === '4624' ? 'success' : null),
        category,
        mitre_tactic: obj.mitre_tactic ? String(obj.mitre_tactic) : null,
        mitre_technique: obj.mitre_technique ? String(obj.mitre_technique) : null,
        metadata: obj,
      },
    };
  }

  if (rawLogString.includes('<Event') && rawLogString.includes('<EventID')) {
    const eventId = extractXmlTag(rawLogString, 'EventID') || '0';
    const host = extractXmlTag(rawLogString, 'Computer');
    const user_name =
      extractXmlDataField(rawLogString, 'TargetUserName') ||
      extractXmlDataField(rawLogString, 'SubjectUserName') ||
      extractXmlDataField(rawLogString, 'User');
    const src_ip =
      extractXmlDataField(rawLogString, 'IpAddress') ||
      extractXmlDataField(rawLogString, 'SourceIp');
    const dst_ip = extractXmlDataField(rawLogString, 'DestinationIp');
    const dstPortVal = Number(extractXmlDataField(rawLogString, 'DestinationPort') || 0);
    const process_name =
      extractXmlDataField(rawLogString, 'NewProcessName') ||
      extractXmlDataField(rawLogString, 'Image');
    const command_line = extractXmlDataField(rawLogString, 'CommandLine');
    const parent_process =
      extractXmlDataField(rawLogString, 'ParentProcessName') ||
      extractXmlDataField(rawLogString, 'ParentImage');
    const timeMatch = rawLogString.match(/SystemTime=["']([^"']+)["']/i);
    const queryName = extractXmlDataField(rawLogString, 'QueryName');

    const outcome = eventId === '4625' ? 'failure' : eventId === '4624' ? 'success' : 'observed';
    const action =
      eventId === '4625'
        ? 'logon_failed'
        : eventId === '4624'
          ? 'logon_success'
          : eventId === '4688' || eventId === '1'
            ? 'process_create'
            : eventId === '4720'
              ? 'user_created'
              : eventId === '4672'
                ? 'special_privilege_assigned'
                : `win_event_${eventId}`;
    const severity: Severity =
      eventId === '1102' || eventId === '4720'
        ? 'high'
        : eventId === '4625' || eventId === '4688' || eventId === '4672'
          ? 'medium'
          : 'info';

    return {
      rawLogString,
      normalized: {
        event_format: 'windows_xml',
        source_type: defaultSource === 'sysmon' ? 'sysmon' : 'windows_event',
        timestamp: safeIsoTimestamp(timeMatch ? timeMatch[1] : input.timestamp),
        severity,
        host,
        user_name,
        src_ip,
        dst_ip,
        dst_port: Number.isFinite(dstPortVal) && dstPortVal > 0 ? dstPortVal : null,
        domain: queryName,
        url: null,
        process_name,
        command_line,
        parent_process,
        action,
        outcome,
        category: eventId === '4625' || eventId === '4624' ? 'authentication' : 'endpoint',
        mitre_tactic: null,
        mitre_technique: null,
        metadata: { eventId },
      },
    };
  }

  const httpMatch = rawLogString.match(
    /^(\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+"([A-Z]+)\s+(\S+)\s+HTTP\/[0-9.]+"\s+(\d{3})\s+(\d+)/
  );
  if (httpMatch) {
    const [, srcIp, remoteUser, , method, reqUrl, statusStr, bytesStr] = httpMatch;
    const statusCode = Number(statusStr);
    const severity: Severity = statusCode >= 500 ? 'high' : statusCode === 401 || statusCode === 403 ? 'medium' : 'info';
    return {
      rawLogString,
      normalized: {
        event_format: 'http_combined',
        source_type: 'web_access',
        timestamp: safeIsoTimestamp(input.timestamp),
        severity,
        host: extractKv(rawLogString, ['host', 'vhost']) || 'web-gateway',
        user_name: remoteUser !== '-' ? remoteUser : null,
        src_ip: srcIp,
        dst_ip: null,
        dst_port: 443,
        domain: null,
        url: reqUrl,
        process_name: 'nginx',
        command_line: `${method} ${reqUrl} -> ${statusCode}`,
        parent_process: null,
        action: `http_${method.toLowerCase()}`,
        outcome: statusCode < 400 ? 'success' : 'failure',
        category: 'web_traffic',
        mitre_tactic: null,
        mitre_technique: null,
        metadata: { method, statusCode, bytes: Number(bytesStr) },
      },
    };
  }

  const sshFailed = rawLogString.match(/sshd\[\d+\]:\s+Failed\s+(?:password|publickey)\s+for\s+(?:invalid user\s+)?([^\s]+)\s+from\s+(\d+\.\d+\.\d+\.\d+)/i);
  const sshAccepted = rawLogString.match(/sshd\[\d+\]:\s+Accepted\s+(?:password|publickey)\s+for\s+([^\s]+)\s+from\s+(\d+\.\d+\.\d+\.\d+)/i);
  const sudoMatch = rawLogString.match(/sudo:\s+([^\s:]+)\s*:.*USER=([^\s;]+).*COMMAND=(.+)$/i);
  const syslogHost = rawLogString.match(/^(?:<\d+>)?(?:[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T[^\s]+)\s+([A-Za-z0-9._-]+)\s+/);

  const allIps = rawLogString.match(IP_REGEX) || [];
  const urls = rawLogString.match(URL_REGEX) || [];
  const domains = rawLogString.match(DOMAIN_REGEX) || [];

  const host =
    extractKv(rawLogString, ['host', 'hostname', 'Computer', 'node']) ||
    (syslogHost ? syslogHost[1] : null);
  const user_name =
    (sshFailed ? sshFailed[1] : null) ||
    (sshAccepted ? sshAccepted[1] : null) ||
    (sudoMatch ? sudoMatch[1] : null) ||
    extractKv(rawLogString, ['user', 'user_name', 'TargetUserName', 'acct']);
  const src_ip =
    (sshFailed ? sshFailed[2] : null) ||
    (sshAccepted ? sshAccepted[2] : null) ||
    extractKv(rawLogString, ['src_ip', 'src', 'SRC', 'IpAddress', 'client_ip']) ||
    allIps[0] ||
    null;
  const dst_ip =
    extractKv(rawLogString, ['dst_ip', 'dst', 'DST', 'DestinationIp']) ||
    (allIps.length > 1 ? allIps[1] : null);
  const dstPortStr = extractKv(rawLogString, ['dst_port', 'dpt', 'DPT', 'DestinationPort', 'port']);
  const dst_port = dstPortStr && /^\d+$/.test(dstPortStr) ? Number(dstPortStr) : null;
  const domain = extractKv(rawLogString, ['domain', 'query', 'qname', 'QueryName']) || domains[0] || null;
  const url = extractKv(rawLogString, ['url', 'uri']) || urls[0] || null;
  const process_name =
    (sudoMatch ? 'sudo' : null) ||
    (sshFailed || sshAccepted ? 'sshd' : null) ||
    extractKv(rawLogString, ['proc', 'process', 'Image', 'NewProcessName']);
  const command_line =
    (sudoMatch ? sudoMatch[3].trim() : null) ||
    extractKv(rawLogString, ['cmd', 'command', 'CommandLine', 'COMMAND']) ||
    rawLogString;

  let action = extractKv(rawLogString, ['action', 'act']) || 'syslog_event';
  let outcome = extractKv(rawLogString, ['outcome', 'status', 'result']);
  let category = defaultSource === 'firewall' ? 'network_firewall' : defaultSource === 'dns' ? 'dns' : 'system_log';
  let severity: Severity = 'info';

  if (sshFailed) {
    action = 'ssh_failed';
    outcome = 'failure';
    category = 'authentication';
    severity = 'medium';
  } else if (sshAccepted) {
    action = 'ssh_accepted';
    outcome = 'success';
    category = 'authentication';
  } else if (sudoMatch) {
    action = 'sudo_exec';
    outcome = 'success';
    category = 'privilege_escalation';
    severity = 'medium';
  } else if (/EventID=4625/i.test(rawLogString)) {
    action = 'logon_failed';
    outcome = 'failure';
    category = 'authentication';
    severity = 'medium';
  } else if (/EventID=4624/i.test(rawLogString)) {
    action = 'logon_success';
    outcome = 'success';
    category = 'authentication';
  } else if (/EventID=4720|useradd|adduser/i.test(rawLogString)) {
    action = 'user_created';
    outcome = 'success';
    category = 'account_management';
    severity = 'high';
  } else if (/EventID=4688|-enc|powershell/i.test(rawLogString)) {
    action = 'process_create';
    outcome = 'observed';
    category = 'process_execution';
    severity = 'high';
  } else if (/vssadmin|delete\s+shadows|wevtutil\s+cl|EventID=1102/i.test(rawLogString)) {
    action = 'defense_evasion_or_impact';
    outcome = 'observed';
    category = 'endpoint_impact';
    severity = 'critical';
  }

  return {
    rawLogString,
    normalized: {
      event_format: 'syslog_kv',
      source_type: defaultSource,
      timestamp: safeIsoTimestamp(input.timestamp),
      severity,
      host,
      user_name,
      src_ip,
      dst_ip,
      dst_port,
      domain,
      url,
      process_name,
      command_line,
      parent_process: extractKv(rawLogString, ['parent', 'ParentImage']),
      action,
      outcome: outcome ? outcome.toLowerCase() : null,
      category,
      mitre_tactic: null,
      mitre_technique: null,
      metadata: { parsedFrom: 'syslog_kv' },
    },
  };
}

export function matchEventAgainstIocs(
  normalized: NormalizedFields,
  rawLog: string,
  organizationId = 'org-default-enterprise',
  departmentId: string | null = null
): SocIocRecord[] {
  const db = getDb();
  const activeIocs = db
    .prepare(
      `SELECT * FROM soc_iocs
       WHERE status = 'active'
         AND (organization_id = ? OR organization_id = 'platform')
         AND (? IS NULL OR organization_id = 'platform' OR department_id IS NULL OR department_id = ?)`
    )
    .all(organizationId, departmentId, departmentId) as SocIocRecord[];
  if (activeIocs.length === 0) return [];

  const matched: SocIocRecord[] = [];
  const rawLower = rawLog.toLowerCase();
  const ips = new Set([normalized.src_ip, normalized.dst_ip].filter(Boolean).map((v) => String(v).toLowerCase()));
  const hashes = new Set((rawLog.match(SHA256_REGEX) || []).map((h) => h.toLowerCase()));

  for (const ioc of activeIocs) {
    const valLower = ioc.value.toLowerCase();
    let hit = false;
    if (ioc.indicator_type === 'ip') {
      hit = ips.has(valLower) || rawLower.includes(valLower);
    } else if (ioc.indicator_type === 'domain') {
      hit =
        normalized.domain?.toLowerCase() === valLower ||
        normalized.domain?.toLowerCase().endsWith(`.${valLower}`) ||
        rawLower.includes(valLower);
    } else if (ioc.indicator_type === 'url') {
      hit = normalized.url?.toLowerCase() === valLower || rawLower.includes(valLower);
    } else if (ioc.indicator_type === 'sha256') {
      hit = hashes.has(valLower) || rawLower.includes(valLower);
    } else {
      hit = rawLower.includes(valLower);
    }
    if (hit) matched.push(ioc);
  }
  return matched;
}

export function resolveEnrichedAssetId(
  normalized: NormalizedFields,
  organizationId = 'org-default-enterprise',
  departmentId: string | null = null
): string | null {
  const db = getDb();
  const assets = db
    .prepare(
      `SELECT id, name, target_value, authorized_scope_patterns
       FROM assets
       WHERE organization_id = ?
         AND (? IS NULL OR department_id IS NULL OR department_id = ?)`
    )
    .all(organizationId, departmentId, departmentId) as Array<
    Pick<AssetRecord, 'id' | 'name' | 'target_value' | 'authorized_scope_patterns'>
  >;
  const candidates = [normalized.host, normalized.dst_ip, normalized.src_ip, normalized.domain]
    .filter(Boolean)
    .map((v) => String(v).toLowerCase());

  for (const a of assets) {
    const hay = `${a.name} ${a.target_value} ${a.authorized_scope_patterns}`.toLowerCase();
    for (const c of candidates) {
      if (c && hay.includes(c)) return a.id;
    }
  }
  return null;
}

export function ingestSocEvents(params: {
  events: RawIngestEventInput[];
  defaultCollectorId?: string;
  defaultEngagementId?: string;
  organizationId?: string;
  departmentId?: string | null;
  retentionDays?: number;
  isTestData?: boolean;
}): {
  ingestedEvents: SocEventRecord[];
  collectorUpdated: string | null;
  iocHitCount: number;
} {
  const db = getDb();
  const now = new Date().toISOString();
  const effOrgId = params.organizationId || 'org-default-enterprise';
  const effDeptId = params.departmentId ?? null;
  const retentionDays = Math.max(1, Math.min(365, params.retentionDays ?? 30));
  const retentionExpiresAt = new Date(Date.now() + retentionDays * 86400_000).toISOString();
  const collectorId = params.defaultCollectorId || 'collector-api-default';

  const checkCollectorAccess = (cId: string) => {
    const col = db
      .prepare('SELECT id, organization_id, department_id FROM soc_collectors WHERE id = ?')
      .get(cId) as { id: string; organization_id?: string | null; department_id?: string | null } | undefined;
    if (col && col.organization_id !== 'platform') {
      if (col.organization_id && col.organization_id !== effOrgId) {
        throw new Error('Cross-organization tenant isolation blocks ingestion to another tenant collector.');
      }
      if (effDeptId && col.department_id && col.department_id !== effDeptId) {
        throw new Error('Department isolation blocks ingestion to another department collector.');
      }
    }
    return col;
  };

  checkCollectorAccess(collectorId);

  const checkEngagementAccess = (eId?: string | null) => {
    if (!eId) return;
    const eng = db
      .prepare('SELECT id, organization_id, department_id FROM engagements WHERE id = ?')
      .get(eId) as { id: string; organization_id?: string | null; department_id?: string | null } | undefined;
    if (eng && eng.organization_id && eng.organization_id !== effOrgId) {
      throw new Error('Cross-organization tenant isolation blocks ingestion to another tenant engagement.');
    }
    if (eng && effDeptId && eng.department_id && eng.department_id !== effDeptId) {
      throw new Error('Department isolation blocks ingestion to another department engagement.');
    }
  };

  checkEngagementAccess(params.defaultEngagementId);

  const insertStmt = db.prepare(`
    INSERT INTO soc_events (
      id, organization_id, department_id, collector_id, engagement_id, asset_id, source_type, event_format, raw_log, raw_hash_sha256,
      timestamp, severity, host, user_name, src_ip, dst_ip, dst_port, domain, url,
      process_name, command_line, parent_process, action, outcome, category,
      mitre_tactic, mitre_technique, ioc_matches_json, normalized_json,
      is_test_data, retention_expires_at, ingested_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const updateIocHit = db.prepare(
    'UPDATE soc_iocs SET hit_count = hit_count + 1, last_seen = ? WHERE id = ?'
  );

  const ingestedEvents: SocEventRecord[] = [];
  let iocHitCount = 0;

  for (const item of params.events) {
    const itemOrgId = effOrgId;
    const itemDeptId = item.departmentId !== undefined ? item.departmentId : effDeptId;
    const itemCollectorId = item.collectorId || collectorId;
    if (itemCollectorId !== collectorId) checkCollectorAccess(itemCollectorId);
    const itemEngagementId =
      item.engagementId ||
      params.defaultEngagementId ||
      (itemOrgId === 'org-default-enterprise' ? 'engagement-local-lab' : null);
    if (item.engagementId && item.engagementId !== params.defaultEngagementId) {
      checkEngagementAccess(item.engagementId);
    }

    const { rawLogString, normalized } = parseAndNormalizeLog(item);
    if (!rawLogString) continue;

    const rawHash = crypto.createHash('sha256').update(rawLogString).digest('hex');
    const matchedIocs = matchEventAgainstIocs(normalized, rawLogString, itemOrgId, itemDeptId);
    if (matchedIocs.length > 0) {
      iocHitCount += matchedIocs.length;
      for (const ioc of matchedIocs) {
        updateIocHit.run(now, ioc.id);
      }
      if (normalized.severity === 'info' || normalized.severity === 'low') {
        normalized.severity = 'high';
      }
    }

    const assetId = resolveEnrichedAssetId(normalized, itemOrgId, itemDeptId);
    const id = crypto.randomUUID();
    const isTest = item.isTestData ?? params.isTestData ? 1 : 0;

    const record: SocEventRecord = {
      id,
      organization_id: itemOrgId,
      department_id: itemDeptId,
      collector_id: itemCollectorId,
      engagement_id: itemEngagementId,
      asset_id: assetId,
      source_type: normalized.source_type,
      event_format: normalized.event_format,
      raw_log: rawLogString,
      raw_hash_sha256: rawHash,
      timestamp: normalized.timestamp,
      severity: normalized.severity,
      host: normalized.host,
      user_name: normalized.user_name,
      src_ip: normalized.src_ip,
      dst_ip: normalized.dst_ip,
      dst_port: normalized.dst_port,
      domain: normalized.domain,
      url: normalized.url,
      process_name: normalized.process_name,
      command_line: normalized.command_line,
      parent_process: normalized.parent_process,
      action: normalized.action,
      outcome: normalized.outcome,
      category: normalized.category,
      mitre_tactic: normalized.mitre_tactic,
      mitre_technique: normalized.mitre_technique,
      ioc_matches_json: JSON.stringify(matchedIocs.map((m) => ({ id: m.id, type: m.indicator_type, value: m.value, family: m.threat_family }))),
      normalized_json: JSON.stringify(normalized.metadata),
      is_test_data: isTest,
      retention_expires_at: retentionExpiresAt,
      ingested_at: now,
    };

    insertStmt.run(
      record.id,
      itemOrgId,
      itemDeptId,
      record.collector_id,
      record.engagement_id,
      record.asset_id,
      record.source_type,
      record.event_format,
      record.raw_log,
      record.raw_hash_sha256,
      record.timestamp,
      record.severity,
      record.host,
      record.user_name,
      record.src_ip,
      record.dst_ip,
      record.dst_port,
      record.domain,
      record.url,
      record.process_name,
      record.command_line,
      record.parent_process,
      record.action,
      record.outcome,
      record.category,
      record.mitre_tactic,
      record.mitre_technique,
      record.ioc_matches_json,
      record.normalized_json,
      record.is_test_data,
      record.retention_expires_at,
      record.ingested_at
    );

    ingestedEvents.push(record);
  }

  if (ingestedEvents.length > 0) {
    const usedCollector = db
      .prepare('SELECT id, organization_id FROM soc_collectors WHERE id = ?')
      .get(collectorId) as { id: string; organization_id?: string | null } | undefined;
    if (usedCollector && (usedCollector.organization_id === effOrgId || usedCollector.organization_id === 'platform')) {
      db.prepare(`
        UPDATE soc_collectors
        SET status = 'OPERATIONAL',
            ingested_count = ingested_count + ?,
            eps = ?,
            last_event_at = ?,
            last_error = NULL,
            updated_at = ?
        WHERE id = ?
      `).run(ingestedEvents.length, ingestedEvents.length, now, now, collectorId);
    }
  }

  return {
    ingestedEvents,
    collectorUpdated: collectorId,
    iocHitCount,
  };
}

export function registerSocCollector(params: {
  name: string;
  sourceType: SocSourceType;
  transport: SocCollectorRecord['transport'];
  endpointOrPath: string;
  config?: Record<string, unknown>;
  createdBy: string;
  organizationId?: string;
  departmentId?: string | null;
}): SocCollectorRecord {
  const db = getDb();
  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  const effOrgId = params.organizationId || 'org-default-enterprise';
  const effDeptId = params.departmentId ?? null;
  db.prepare(`
    INSERT INTO soc_collectors (
      id, organization_id, department_id, name, source_type, transport, endpoint_or_path, status,
      eps, ingested_count, error_count, last_event_at, last_error,
      config_json, created_by, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'OPERATIONAL', 0, 0, 0, NULL, NULL, ?, ?, ?, ?)
  `).run(
    id,
    effOrgId,
    effDeptId,
    params.name,
    params.sourceType,
    params.transport,
    params.endpointOrPath,
    JSON.stringify(params.config || {}),
    params.createdBy,
    now,
    now
  );
  return db.prepare('SELECT * FROM soc_collectors WHERE id = ?').get(id) as SocCollectorRecord;
}

export function pruneSocRetention(
  organizationId = 'org-default-enterprise',
  departmentId: string | null = null
): { deletedEvents: number } {
  const db = getDb();
  const now = new Date().toISOString();
  const res = departmentId
    ? db
        .prepare('DELETE FROM soc_events WHERE retention_expires_at < ? AND organization_id = ? AND department_id = ?')
        .run(now, organizationId, departmentId)
    : db
        .prepare('DELETE FROM soc_events WHERE retention_expires_at < ? AND organization_id = ?')
        .run(now, organizationId);
  return { deletedEvents: Number(res.changes || 0) };
}
