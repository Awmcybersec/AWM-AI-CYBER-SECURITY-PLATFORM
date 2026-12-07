import crypto from 'node:crypto';
import { getDb } from '@/lib/db';
import { validateResolvedAddressSafety, validateUrlSafety } from '@/lib/security/scope';
import type {
  DiscoveredAssetRecord,
  Severity,
  SocEventRecord,
  SocForensicArtifactRecord,
  SocHuntingQueryRecord,
  SocIocRecord,
} from '@/lib/types';

export interface ThreatHuntFilter {
  text?: string;
  host?: string;
  user_name?: string;
  src_ip?: string;
  domain?: string;
  process_name?: string;
  severity?: string;
  mitre_technique?: string;
  category?: string;
  timeFrom?: string;
  timeTo?: string;
  limit?: number;
  organizationId?: string;
  departmentIds?: string[] | null;
}

export function upsertSocIoc(params: {
  indicatorType: SocIocRecord['indicator_type'];
  value: string;
  threatFamily: string;
  severity: Severity;
  confidenceScore?: number;
  source?: string;
  tags?: string[];
  notes?: string;
  organizationId?: string;
  departmentId?: string | null;
}): SocIocRecord {
  const db = getDb();
  const now = new Date().toISOString();
  const effOrgId = params.organizationId || 'org-default-enterprise';
  const effDeptId = params.departmentId ?? null;
  const cleanValue = params.value.trim();
  const existing = db
    .prepare(
      'SELECT * FROM soc_iocs WHERE indicator_type = ? AND lower(value) = lower(?) AND organization_id = ? LIMIT 1'
    )
    .get(params.indicatorType, cleanValue, effOrgId) as SocIocRecord | undefined;

  if (existing) {
    db.prepare(`
      UPDATE soc_iocs
      SET threat_family = ?,
          severity = ?,
          confidence_score = ?,
          status = 'active',
          source = ?,
          tags_json = ?,
          last_seen = ?,
          notes = ?
      WHERE id = ?
    `).run(
      params.threatFamily,
      params.severity,
      Math.max(1, Math.min(100, params.confidenceScore ?? existing.confidence_score)),
      params.source || existing.source,
      JSON.stringify(params.tags || JSON.parse(existing.tags_json || '[]')),
      now,
      params.notes ?? existing.notes,
      existing.id
    );
    return db.prepare('SELECT * FROM soc_iocs WHERE id = ?').get(existing.id) as SocIocRecord;
  }

  const id = crypto.randomUUID();
  db.prepare(`
    INSERT INTO soc_iocs (
      id, organization_id, department_id, indicator_type, value, threat_family, severity, confidence_score,
      status, source, tags_json, first_seen, last_seen, hit_count, notes
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, 0, ?)
  `).run(
    id,
    effOrgId,
    effDeptId,
    params.indicatorType,
    cleanValue,
    params.threatFamily,
    params.severity,
    Math.max(1, Math.min(100, params.confidenceScore ?? 80)),
    params.source || 'analyst_intel',
    JSON.stringify(params.tags || []),
    now,
    now,
    params.notes || ''
  );
  return db.prepare('SELECT * FROM soc_iocs WHERE id = ?').get(id) as SocIocRecord;
}

export function lookupIocInTelemetry(
  indicatorValue: string,
  organizationId = 'org-default-enterprise',
  departmentIds: string[] | null = null
): {
  indicator: string;
  iocRecord: SocIocRecord | null;
  matchingEvents: SocEventRecord[];
  matchingDiscoveredAssets: DiscoveredAssetRecord[];
} {
  const db = getDb();
  const clean = indicatorValue.trim();
  const iocRecord =
    (db
      .prepare(
        `SELECT * FROM soc_iocs
         WHERE lower(value) = lower(?)
           AND (organization_id = ? OR organization_id = 'platform')
         ORDER BY CASE WHEN organization_id = ? THEN 0 ELSE 1 END
         LIMIT 1`
      )
      .get(clean, organizationId, organizationId) as SocIocRecord | undefined) || null;

  const like = `%${clean.toLowerCase()}%`;
  const hasDeptFilter = Array.isArray(departmentIds) && departmentIds.length > 0;
  const deptSql = hasDeptFilter
    ? `AND (department_id IS NULL OR department_id IN (${departmentIds.map(() => '?').join(',')}))`
    : '';
  const deptArgs = hasDeptFilter ? departmentIds : [];

  const matchingEvents = db
    .prepare(
      `SELECT * FROM soc_events
       WHERE organization_id = ?
         ${deptSql}
         AND (
           lower(raw_log) LIKE ?
           OR lower(COALESCE(src_ip, '')) = lower(?)
           OR lower(COALESCE(dst_ip, '')) = lower(?)
           OR lower(COALESCE(domain, '')) LIKE ?
           OR lower(COALESCE(url, '')) LIKE ?
         )
       ORDER BY timestamp DESC LIMIT 50`
    )
    .all(organizationId, ...deptArgs, like, clean, clean, like, like) as SocEventRecord[];

  const matchingDiscoveredAssets = db
    .prepare(
      `SELECT * FROM discovered_assets
       WHERE organization_id = ?
         ${deptSql}
         AND lower(value) LIKE ?
       ORDER BY created_at DESC LIMIT 25`
    )
    .all(organizationId, ...deptArgs, like) as DiscoveredAssetRecord[];

  return {
    indicator: clean,
    iocRecord,
    matchingEvents,
    matchingDiscoveredAssets,
  };
}

export async function importExternalIocFeed(
  feedUrl: string,
  threatFamily: string,
  organizationId = 'org-default-enterprise',
  departmentId: string | null = null
): Promise<{
  importedCount: number;
  sourceUrl: string;
}> {
  const urlCheck = validateUrlSafety(feedUrl);
  if (!urlCheck.valid) {
    throw new Error(urlCheck.error || 'Invalid feed URL');
  }
  const dnsCheck = await validateResolvedAddressSafety(feedUrl, { allowLocalFixture: false });
  if (!dnsCheck.safe) {
    throw new Error(dnsCheck.error || 'Feed URL blocked by SSRF policy');
  }

  const res = await fetch(feedUrl, {
    method: 'GET',
    redirect: 'manual',
    signal: AbortSignal.timeout(5000),
  });
  if (!res.ok) {
    throw new Error(`Threat feed HTTP ${res.status}`);
  }
  const text = (await res.text()).slice(0, 250_000);
  const lines = text.split(/\r?\n/);
  let importedCount = 0;

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const token = trimmed.split(/[\s,;]+/)[0];
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(token)) {
      upsertSocIoc({
        indicatorType: 'ip',
        value: token,
        threatFamily,
        severity: 'high',
        confidenceScore: 75,
        source: `external_feed:${new URL(feedUrl).hostname}`,
        tags: ['external-feed'],
        organizationId,
        departmentId,
      });
      importedCount++;
    } else if (/^[a-f0-9]{64}$/i.test(token)) {
      upsertSocIoc({
        indicatorType: 'sha256',
        value: token.toLowerCase(),
        threatFamily,
        severity: 'high',
        confidenceScore: 80,
        source: `external_feed:${new URL(feedUrl).hostname}`,
        tags: ['external-feed'],
        organizationId,
        departmentId,
      });
      importedCount++;
    }
    if (importedCount >= 100) break;
  }

  return { importedCount, sourceUrl: feedUrl };
}

export function executeThreatHunt(filter: ThreatHuntFilter): {
  events: SocEventRecord[];
  totalMatched: number;
  hostSummary: Array<{ host: string; count: number }>;
  techniqueSummary: Array<{ technique: string; count: number }>;
} {
  const db = getDb();
  const effOrgId = filter.organizationId || 'org-default-enterprise';
  const clauses: string[] = ['organization_id = ?'];
  const params: Array<string | number> = [effOrgId];

  if (Array.isArray(filter.departmentIds) && filter.departmentIds.length > 0) {
    clauses.push(`(department_id IS NULL OR department_id IN (${filter.departmentIds.map(() => '?').join(',')}))`);
    params.push(...filter.departmentIds);
  }

  if (filter.text?.trim()) {
    const like = `%${filter.text.trim().toLowerCase()}%`;
    clauses.push(
      '(lower(raw_log) LIKE ? OR lower(COALESCE(command_line, \'\')) LIKE ? OR lower(COALESCE(url, \'\')) LIKE ? OR lower(COALESCE(action, \'\')) LIKE ?)'
    );
    params.push(like, like, like, like);
  }
  if (filter.host?.trim()) {
    clauses.push("lower(COALESCE(host, '')) LIKE ?");
    params.push(`%${filter.host.trim().toLowerCase()}%`);
  }
  if (filter.user_name?.trim()) {
    clauses.push("lower(COALESCE(user_name, '')) LIKE ?");
    params.push(`%${filter.user_name.trim().toLowerCase()}%`);
  }
  if (filter.src_ip?.trim()) {
    clauses.push("(COALESCE(src_ip, '') = ? OR COALESCE(dst_ip, '') = ?)");
    params.push(filter.src_ip.trim(), filter.src_ip.trim());
  }
  if (filter.domain?.trim()) {
    clauses.push("lower(COALESCE(domain, '')) LIKE ?");
    params.push(`%${filter.domain.trim().toLowerCase()}%`);
  }
  if (filter.process_name?.trim()) {
    clauses.push("lower(COALESCE(process_name, '')) LIKE ?");
    params.push(`%${filter.process_name.trim().toLowerCase()}%`);
  }
  if (filter.severity?.trim()) {
    clauses.push('severity = ?');
    params.push(filter.severity.trim().toLowerCase());
  }
  if (filter.mitre_technique?.trim()) {
    clauses.push("lower(COALESCE(mitre_technique, '')) LIKE ?");
    params.push(`%${filter.mitre_technique.trim().toLowerCase()}%`);
  }
  if (filter.category?.trim()) {
    clauses.push("lower(category) = ?");
    params.push(filter.category.trim().toLowerCase());
  }
  if (filter.timeFrom?.trim()) {
    clauses.push('timestamp >= ?');
    params.push(filter.timeFrom.trim());
  }
  if (filter.timeTo?.trim()) {
    clauses.push('timestamp <= ?');
    params.push(filter.timeTo.trim());
  }

  const where = `WHERE ${clauses.join(' AND ')}`;
  const limit = Math.max(1, Math.min(500, Number(filter.limit || 150)));

  const countRow = db
    .prepare(`SELECT COUNT(*) as cnt FROM soc_events ${where}`)
    .get(...params) as { cnt: number };

  const events = db
    .prepare(`SELECT * FROM soc_events ${where} ORDER BY timestamp DESC LIMIT ?`)
    .all(...params, limit) as SocEventRecord[];

  const hostCounts = new Map<string, number>();
  const techCounts = new Map<string, number>();
  for (const ev of events) {
    const h = ev.host || 'unknown';
    hostCounts.set(h, (hostCounts.get(h) || 0) + 1);
    if (ev.mitre_technique) {
      techCounts.set(ev.mitre_technique, (techCounts.get(ev.mitre_technique) || 0) + 1);
    }
  }

  return {
    events,
    totalMatched: countRow.cnt,
    hostSummary: Array.from(hostCounts.entries()).map(([host, count]) => ({ host, count })),
    techniqueSummary: Array.from(techCounts.entries()).map(([technique, count]) => ({ technique, count })),
  };
}

export function saveAndRunHuntQuery(params: {
  name: string;
  description: string;
  filter: ThreatHuntFilter;
  createdBy: string;
  organizationId?: string;
  departmentId?: string | null;
  departmentIds?: string[] | null;
}): {
  query: SocHuntingQueryRecord;
  result: ReturnType<typeof executeThreatHunt>;
} {
  const db = getDb();
  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  const effOrgId = params.organizationId || params.filter.organizationId || 'org-default-enterprise';
  const effDeptId = params.departmentId ?? null;
  const result = executeThreatHunt({
    ...params.filter,
    organizationId: effOrgId,
    departmentIds: params.departmentIds ?? params.filter.departmentIds ?? null,
  });

  db.prepare(`
    INSERT INTO soc_hunting_queries (
      id, organization_id, department_id, name, description, filter_json, created_by, last_run_at, last_hit_count, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    effOrgId,
    effDeptId,
    params.name,
    params.description,
    JSON.stringify(params.filter),
    params.createdBy,
    now,
    result.totalMatched,
    now
  );

  const query = db.prepare('SELECT * FROM soc_hunting_queries WHERE id = ?').get(id) as SocHuntingQueryRecord;
  return { query, result };
}

export function collectForensicArtifact(params: {
  incidentId?: string | null;
  artifactType: SocForensicArtifactRecord['artifact_type'];
  title: string;
  sourceHost: string;
  contentExcerpt: string;
  metadata?: Record<string, unknown>;
  collectedBy: string;
  organizationId?: string;
  departmentId?: string | null;
}): SocForensicArtifactRecord {
  const db = getDb();
  const effOrgId = params.organizationId || 'org-default-enterprise';
  const effDeptId = params.departmentId ?? null;

  if (params.incidentId) {
    const inc = db
      .prepare('SELECT organization_id, department_id FROM soc_incidents WHERE id = ?')
      .get(params.incidentId) as { organization_id?: string | null; department_id?: string | null } | undefined;
    if (inc && inc.organization_id && inc.organization_id !== effOrgId) {
      throw new Error('Cross-organization tenant isolation blocks attaching forensic artifact to another tenant incident.');
    }
    if (inc && effDeptId && inc.department_id && inc.department_id !== effDeptId) {
      throw new Error('Department isolation blocks attaching forensic artifact to another department incident.');
    }
  }

  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  const excerpt = params.contentExcerpt.slice(0, 64_000);
  const sha256Hash = crypto.createHash('sha256').update(excerpt).digest('hex');

  const custodyLog = [
    {
      timestamp: now,
      actor: params.collectedBy,
      action: 'COLLECTED_AND_HASHED',
      sha256_hash: sha256Hash,
    },
  ];

  db.prepare(`
    INSERT INTO soc_forensic_artifacts (
      id, organization_id, department_id, incident_id, artifact_type, title, source_host, content_excerpt,
      metadata_json, sha256_hash, custody_log_json, collected_by, collected_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    effOrgId,
    effDeptId,
    params.incidentId ?? null,
    params.artifactType,
    params.title,
    params.sourceHost,
    excerpt,
    JSON.stringify(params.metadata || {}),
    sha256Hash,
    JSON.stringify(custodyLog),
    params.collectedBy,
    now
  );

  return db.prepare('SELECT * FROM soc_forensic_artifacts WHERE id = ?').get(id) as SocForensicArtifactRecord;
}

export function verifyForensicArtifactIntegrity(
  artifactId: string,
  actorEmail: string,
  organizationId?: string
): {
  artifact: SocForensicArtifactRecord;
  integrityValid: boolean;
  storedHash: string;
  recomputedHash: string;
} {
  const db = getDb();
  const artifact = db
    .prepare('SELECT * FROM soc_forensic_artifacts WHERE id = ?')
    .get(artifactId) as SocForensicArtifactRecord | undefined;
  if (!artifact) throw new Error('Forensic artifact not found');
  if (organizationId && artifact.organization_id && artifact.organization_id !== organizationId) {
    throw new Error('Cross-organization tenant isolation blocks verifying another tenant forensic artifact.');
  }

  const recomputedHash = crypto.createHash('sha256').update(artifact.content_excerpt).digest('hex');
  const integrityValid = recomputedHash === artifact.sha256_hash;
  const now = new Date().toISOString();
  const log = JSON.parse(artifact.custody_log_json || '[]') as Array<Record<string, unknown>>;
  log.push({
    timestamp: now,
    actor: actorEmail,
    action: integrityValid ? 'INTEGRITY_VERIFIED' : 'INTEGRITY_MISMATCH',
    recomputedHash,
  });

  db.prepare('UPDATE soc_forensic_artifacts SET custody_log_json = ? WHERE id = ?').run(
    JSON.stringify(log),
    artifact.id
  );

  const updated = db
    .prepare('SELECT * FROM soc_forensic_artifacts WHERE id = ?')
    .get(artifact.id) as SocForensicArtifactRecord;

  return {
    artifact: updated,
    integrityValid,
    storedHash: artifact.sha256_hash,
    recomputedHash,
  };
}
