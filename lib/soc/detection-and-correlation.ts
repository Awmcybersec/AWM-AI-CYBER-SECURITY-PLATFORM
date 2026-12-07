import crypto from 'node:crypto';
import { getDb } from '@/lib/db';
import { addNotification } from '@/lib/platform/jobs';
import type {
  Confidence,
  FindingRecord,
  Severity,
  SocAlertRecord,
  SocDetectionRuleRecord,
  SocEventRecord,
  SocVerificationTier,
} from '@/lib/types';

function shannonEntropy(str: string): number {
  if (!str) return 0;
  const counts = new Map<string, number>();
  for (const ch of str) counts.set(ch, (counts.get(ch) || 0) + 1);
  let entropy = 0;
  for (const c of counts.values()) {
    const p = c / str.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function findCorrelatedPentestFindings(
  eventGroup: SocEventRecord[],
  organizationId: string,
  departmentId: string | null
): string[] {
  const db = getDb();
  const findings = db
    .prepare(
      `SELECT id, asset_id, affected_component, title, category
       FROM findings
       WHERE status != 'false_positive'
         AND organization_id = ?
         AND (? IS NULL OR department_id IS NULL OR department_id = ?)
       ORDER BY created_at DESC LIMIT 120`
    )
    .all(organizationId, departmentId, departmentId) as Array<
    Pick<FindingRecord, 'id' | 'asset_id' | 'affected_component' | 'title' | 'category'>
  >;

  if (findings.length === 0) return [];

  const hosts = new Set<string>();
  const assetIds = new Set<string>();
  const urls = new Set<string>();
  for (const ev of eventGroup) {
    if (ev.asset_id) assetIds.add(ev.asset_id);
    if (ev.host) hosts.add(ev.host.toLowerCase());
    if (ev.dst_ip) hosts.add(ev.dst_ip.toLowerCase());
    if (ev.domain) hosts.add(ev.domain.toLowerCase());
    if (ev.url) urls.add(ev.url.toLowerCase());
  }

  const linked: string[] = [];
  for (const f of findings) {
    const comp = f.affected_component.toLowerCase();
    const matchAsset = f.asset_id && assetIds.has(f.asset_id);
    const matchHost = Array.from(hosts).some((h) => h && comp.includes(h));
    const matchUrl = Array.from(urls).some((u) => {
      const pathOnly = u.split('?')[0];
      return pathOnly.length > 1 && comp.includes(pathOnly);
    });
    if (matchAsset || matchHost || matchUrl) {
      linked.push(f.id);
    }
  }
  return Array.from(new Set(linked)).slice(0, 10);
}

function createOrUpdateAlert(params: {
  rule: SocDetectionRuleRecord;
  title: string;
  description: string;
  severity: Severity;
  confidence: Confidence;
  verificationTier: SocVerificationTier;
  events: SocEventRecord[];
  iocIds?: string[];
  organizationId: string;
  departmentId: string | null;
}): { alert: SocAlertRecord; created: boolean } {
  const db = getDb();
  const now = new Date().toISOString();
  const primary = params.events[0];
  const effOrgId = primary?.organization_id || params.organizationId;
  const effDeptId = primary?.department_id !== undefined ? primary.department_id : params.departmentId;
  const eventIds = Array.from(new Set(params.events.map((e) => e.id)));
  const linkedFindingIds = findCorrelatedPentestFindings(params.events, effOrgId, effDeptId ?? null);

  const existing = db
    .prepare(
      `SELECT * FROM soc_alerts
       WHERE rule_id = ?
         AND organization_id = ?
         AND COALESCE(department_id, '') = COALESCE(?, '')
         AND COALESCE(host, '') = COALESCE(?, '')
         AND COALESCE(src_ip, '') = COALESCE(?, '')
         AND status NOT IN ('resolved', 'false_positive')
       ORDER BY created_at DESC LIMIT 1`
    )
    .get(
      params.rule.id,
      effOrgId,
      effDeptId ?? null,
      primary?.host ?? null,
      primary?.src_ip ?? null
    ) as SocAlertRecord | undefined;

  if (existing) {
    const prevEvents = JSON.parse(existing.event_ids_json || '[]') as string[];
    const mergedEvents = Array.from(new Set([...prevEvents, ...eventIds])).slice(-100);
    const prevFindings = JSON.parse(existing.linked_finding_ids_json || '[]') as string[];
    const mergedFindings = Array.from(new Set([...prevFindings, ...linkedFindingIds]));
    const prevIocs = JSON.parse(existing.ioc_ids_json || '[]') as string[];
    const mergedIocs = Array.from(new Set([...prevIocs, ...(params.iocIds || [])]));

    db.prepare(`
      UPDATE soc_alerts
      SET event_ids_json = ?,
          linked_finding_ids_json = ?,
          ioc_ids_json = ?,
          verification_tier = ?,
          updated_at = ?
      WHERE id = ?
    `).run(
      JSON.stringify(mergedEvents),
      JSON.stringify(mergedFindings),
      JSON.stringify(mergedIocs),
      params.verificationTier,
      now,
      existing.id
    );

    const updated = db.prepare('SELECT * FROM soc_alerts WHERE id = ?').get(existing.id) as SocAlertRecord;
    return { alert: updated, created: false };
  }

  const id = crypto.randomUUID();
  db.prepare(`
    INSERT INTO soc_alerts (
      id, organization_id, department_id, rule_id, collector_id, asset_id, title, description, severity, confidence, verification_tier,
      status, mitre_tactic, mitre_technique, host, user_name, src_ip,
      event_ids_json, linked_finding_ids_json, ioc_ids_json, incident_id, assigned_to,
      ai_triage_json, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'new', ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, '{}', ?, ?)
  `).run(
    id,
    effOrgId,
    effDeptId ?? null,
    params.rule.id,
    primary?.collector_id ?? null,
    primary?.asset_id ?? null,
    params.title,
    params.description,
    params.severity,
    params.confidence,
    params.verificationTier,
    params.rule.mitre_tactic,
    params.rule.mitre_technique,
    primary?.host ?? null,
    primary?.user_name ?? null,
    primary?.src_ip ?? null,
    JSON.stringify(eventIds),
    JSON.stringify(linkedFindingIds),
    JSON.stringify(params.iocIds || []),
    now,
    now
  );

  db.prepare(`
    UPDATE soc_detection_rules
    SET hit_count = hit_count + 1, last_triggered_at = ?
    WHERE id = ?
  `).run(now, params.rule.id);

  const stampEvent = db.prepare(
    'UPDATE soc_events SET mitre_tactic = COALESCE(mitre_tactic, ?), mitre_technique = COALESCE(mitre_technique, ?) WHERE id = ?'
  );
  for (const eid of eventIds) {
    stampEvent.run(params.rule.mitre_tactic, params.rule.mitre_technique, eid);
  }

  if (params.severity === 'critical' || params.severity === 'high') {
    addNotification({
      title: `SOC ${params.severity.toUpperCase()} Alert: ${params.title}`,
      message: `MITRE ${params.rule.mitre_technique} | Host: ${primary?.host || 'unknown'} | Src: ${primary?.src_ip || 'local'}`,
      severity: params.severity,
      linkView: 'soc_operations',
      organizationId: effOrgId,
      departmentId: effDeptId ?? null,
    });
  }

  const created = db.prepare('SELECT * FROM soc_alerts WHERE id = ?').get(id) as SocAlertRecord;
  return { alert: created, created: true };
}

export function runDetectionAndCorrelationEngine(
  eventsScope?: SocEventRecord[],
  options?: { organizationId?: string; departmentId?: string | null }
): {
  evaluatedEvents: number;
  alertsTriggered: SocAlertRecord[];
  newAlertsCount: number;
  mitreTechniquesMatched: string[];
} {
  const db = getDb();
  const effOrgId = options?.organizationId || eventsScope?.[0]?.organization_id || 'org-default-enterprise';
  const effDeptId =
    options?.departmentId !== undefined ? options.departmentId : (eventsScope?.[0]?.department_id ?? null);

  const rules = db
    .prepare(
      `SELECT * FROM soc_detection_rules
       WHERE enabled = 1 AND (organization_id = 'platform' OR organization_id = ?)`
    )
    .all(effOrgId) as SocDetectionRuleRecord[];

  const recentEvents = db
    .prepare(
      `SELECT * FROM soc_events
       WHERE organization_id = ?
         AND (? IS NULL OR department_id IS NULL OR department_id = ?)
       ORDER BY timestamp DESC LIMIT 400`
    )
    .all(effOrgId, effDeptId, effDeptId) as SocEventRecord[];

  const scopedInput =
    eventsScope && eventsScope.length > 0
      ? eventsScope.filter(
          (e) =>
            (!e.organization_id || e.organization_id === effOrgId) &&
            (!effDeptId || !e.department_id || e.department_id === effDeptId)
        )
      : [];
  const targetEvents = scopedInput.length > 0 ? scopedInput : recentEvents;
  if (targetEvents.length === 0) {
    return { evaluatedEvents: 0, alertsTriggered: [], newAlertsCount: 0, mitreTechniquesMatched: [] };
  }

  const triggered: SocAlertRecord[] = [];
  let newAlertsCount = 0;

  for (const rule of rules) {
    let pattern: Record<string, unknown> = {};
    try {
      pattern = JSON.parse(rule.pattern_json || '{}') as Record<string, unknown>;
    } catch {
      pattern = {};
    }

    if (rule.logic_type === 'ioc') {
      const iocEvents = targetEvents.filter((e) => {
        try {
          return (JSON.parse(e.ioc_matches_json || '[]') as unknown[]).length > 0;
        } catch {
          return false;
        }
      });
      if (iocEvents.length > 0) {
        const iocIds: string[] = [];
        for (const ev of iocEvents) {
          try {
            const parsed = JSON.parse(ev.ioc_matches_json || '[]') as Array<{ id: string }>;
            for (const m of parsed) iocIds.push(m.id);
          } catch {
            // ignore
          }
        }
        const res = createOrUpdateAlert({
          rule,
          title: `${rule.name} (${iocIds.length} IOC match)`,
          description: `Ingested telemetry matched known active Threat Intelligence IOCs on host ${iocEvents[0].host || 'unknown'}.`,
          severity: rule.severity,
          confidence: 'confirmed',
          verificationTier: 'confirmed',
          events: iocEvents,
          iocIds: Array.from(new Set(iocIds)),
          organizationId: effOrgId,
          departmentId: effDeptId,
        });
        triggered.push(res.alert);
        if (res.created) newAlertsCount++;
      }
      continue;
    }

    if (rule.logic_type === 'pattern') {
      if (pattern.dnsTunnelHeuristic) {
        const minLen = Number(pattern.minSubdomainLength || 36);
        const matches = targetEvents.filter((ev) => {
          if (!ev.domain) return false;
          const firstLabel = ev.domain.split('.')[0] || '';
          return firstLabel.length >= minLen || (firstLabel.length >= 20 && shannonEntropy(firstLabel) >= 3.6);
        });
        if (matches.length > 0) {
          const res = createOrUpdateAlert({
            rule,
            title: `${rule.name}: ${matches[0].domain}`,
            description: `Suspicious high-entropy or oversized DNS subdomain query detected (${matches[0].domain}).`,
            severity: rule.severity,
            confidence: 'firm',
            verificationTier: 'suspicious_indicator',
            events: matches,
            organizationId: effOrgId,
            departmentId: effDeptId,
          });
          triggered.push(res.alert);
          if (res.created) newAlertsCount++;
        }
        continue;
      }

      if (Array.isArray(pattern.ports)) {
        const suspiciousPorts = new Set((pattern.ports as number[]).map(Number));
        const matches = targetEvents.filter((ev) => ev.dst_port !== null && suspiciousPorts.has(ev.dst_port));
        if (matches.length > 0) {
          const res = createOrUpdateAlert({
            rule,
            title: `${rule.name} (port ${matches[0].dst_port})`,
            description: `Observed outbound/network connection targeting non-standard high-risk port ${matches[0].dst_port} to ${matches[0].dst_ip || 'external host'}.`,
            severity: rule.severity,
            confidence: 'firm',
            verificationTier: 'suspicious_indicator',
            events: matches,
            organizationId: effOrgId,
            departmentId: effDeptId,
          });
          triggered.push(res.alert);
          if (res.created) newAlertsCount++;
        }
        continue;
      }

      if (typeof pattern.regex === 'string') {
        const re = new RegExp(pattern.regex, 'i');
        const decodeSafe = (val: string | null | undefined): string => {
          if (!val || !val.includes('%')) return '';
          try {
            return decodeURIComponent(val.replace(/\+/g, ' '));
          } catch {
            return val.replace(/%20/gi, ' ');
          }
        };
        const matches = targetEvents.filter((ev) => {
          const decodedRaw = decodeSafe(ev.raw_log);
          const decodedUrl = decodeSafe(ev.url);
          return re.test(
            `${ev.raw_log} ${decodedRaw} ${ev.command_line || ''} ${ev.url || ''} ${decodedUrl} ${ev.action || ''}`
          );
        });
        if (matches.length > 0) {
          const hasExplicitPayload =
            rule.category === 'suspicious_powershell' ||
            rule.category === 'unauthorized_account_creation' ||
            rule.category === 'malware_ransomware' ||
            rule.category === 'config_change';
          const res = createOrUpdateAlert({
            rule,
            title: `${rule.name}${matches[0].host ? ` on ${matches[0].host}` : ''}`,
            description: `${rule.description} Matched ${matches.length} telemetry event(s).`,
            severity: rule.severity,
            confidence: hasExplicitPayload ? 'confirmed' : 'firm',
            verificationTier: hasExplicitPayload ? 'confirmed' : 'suspicious_indicator',
            events: matches,
            organizationId: effOrgId,
            departmentId: effDeptId,
          });
          triggered.push(res.alert);
          if (res.created) newAlertsCount++;
        }
      }
      continue;
    }

    if (rule.logic_type === 'threshold') {
      const bySrc = new Map<string, SocEventRecord[]>();
      for (const ev of recentEvents) {
        if (ev.outcome !== 'failure') continue;
        const key = ev.src_ip || ev.host || 'local';
        const list = bySrc.get(key) || [];
        list.push(ev);
        bySrc.set(key, list);
      }
      for (const [src, evs] of bySrc.entries()) {
        if (evs.length >= rule.threshold_count) {
          const res = createOrUpdateAlert({
            rule,
            title: `${rule.name} from ${src} (${evs.length} failures)`,
            description: `Detected ${evs.length} failed authentication attempts originating from ${src} exceeding threshold (${rule.threshold_count}).`,
            severity: rule.severity,
            confidence: 'confirmed',
            verificationTier: 'confirmed',
            events: evs,
            organizationId: effOrgId,
            departmentId: effDeptId,
          });
          triggered.push(res.alert);
          if (res.created) newAlertsCount++;
        }
      }
      continue;
    }

    if (rule.logic_type === 'correlation') {
      if (rule.category === 'password_spraying') {
        const bySrc = new Map<string, { users: Set<string>; events: SocEventRecord[] }>();
        for (const ev of recentEvents) {
          if (ev.outcome !== 'failure' || !ev.src_ip || !ev.user_name) continue;
          const cur = bySrc.get(ev.src_ip) || { users: new Set(), events: [] };
          cur.users.add(ev.user_name.toLowerCase());
          cur.events.push(ev);
          bySrc.set(ev.src_ip, cur);
        }
        for (const [ip, data] of bySrc.entries()) {
          if (data.users.size >= rule.threshold_count) {
            const res = createOrUpdateAlert({
              rule,
              title: `${rule.name}: ${ip} targeted ${data.users.size} users`,
              description: `Source IP ${ip} failed authentication across ${data.users.size} distinct accounts (${Array.from(data.users).slice(0, 6).join(', ')}).`,
              severity: rule.severity,
              confidence: 'confirmed',
              verificationTier: 'confirmed',
              events: data.events,
              organizationId: effOrgId,
              departmentId: effDeptId,
            });
            triggered.push(res.alert);
            if (res.created) newAlertsCount++;
          }
        }
      } else if (rule.category === 'suspicious_authentication') {
        const bySrc = new Map<string, { failures: SocEventRecord[]; successes: SocEventRecord[] }>();
        for (const ev of recentEvents) {
          if (!ev.src_ip || ev.category !== 'authentication') continue;
          const cur = bySrc.get(ev.src_ip) || { failures: [], successes: [] };
          if (ev.outcome === 'failure') cur.failures.push(ev);
          if (ev.outcome === 'success') cur.successes.push(ev);
          bySrc.set(ev.src_ip, cur);
        }
        for (const [ip, data] of bySrc.entries()) {
          if (data.failures.length >= rule.threshold_count && data.successes.length >= 1) {
            const combined = [...data.successes, ...data.failures];
            const res = createOrUpdateAlert({
              rule,
              title: `Suspicious Auth Bypass: ${ip} (${data.failures.length} fails -> login success)`,
              description: `Correlated ${data.failures.length} failures followed by successful login from ${ip} as ${data.successes[0].user_name || 'unknown'}.`,
              severity: 'critical',
              confidence: 'confirmed',
              verificationTier: 'confirmed',
              events: combined,
              organizationId: effOrgId,
              departmentId: effDeptId,
            });
            triggered.push(res.alert);
            if (res.created) newAlertsCount++;
          }
        }
      } else if (rule.category === 'lateral_movement') {
        const re = typeof pattern.regex === 'string' ? new RegExp(pattern.regex, 'i') : null;
        const bySrc = new Map<string, { targets: Set<string>; events: SocEventRecord[] }>();
        for (const ev of recentEvents) {
          const textHit = re ? re.test(`${ev.raw_log} ${ev.command_line || ''}`) : false;
          const portHit = ev.dst_port !== null && [445, 3389, 5985, 22].includes(ev.dst_port);
          if (!textHit && !portHit) continue;
          const actor = ev.src_ip || ev.user_name || ev.host || 'actor';
          const target = ev.dst_ip || ev.host || 'target';
          const cur = bySrc.get(actor) || { targets: new Set(), events: [] };
          cur.targets.add(target);
          cur.events.push(ev);
          bySrc.set(actor, cur);
        }
        for (const [actor, data] of bySrc.entries()) {
          if (data.targets.size >= rule.threshold_count) {
            const res = createOrUpdateAlert({
              rule,
              title: `Lateral Movement: ${actor} across ${data.targets.size} hosts`,
              description: `Actor ${actor} observed targeting multiple internal destinations (${Array.from(data.targets).join(', ')}) over lateral execution/remote admin channels.`,
              severity: rule.severity,
              confidence: 'firm',
              verificationTier: 'suspicious_indicator',
              events: data.events,
              organizationId: effOrgId,
              departmentId: effDeptId,
            });
            triggered.push(res.alert);
            if (res.created) newAlertsCount++;
          }
        }
      }
      continue;
    }

    if (rule.logic_type === 'uba') {
      const offStart = Number(pattern.offHoursUtcStart ?? 0);
      const offEnd = Number(pattern.offHoursUtcEnd ?? 5);
      const anomalyEvents = targetEvents.filter((ev) => {
        if (ev.category !== 'authentication' || ev.outcome !== 'success') return false;
        const hr = new Date(ev.timestamp).getUTCHours();
        return hr >= offStart && hr <= offEnd;
      });
      if (anomalyEvents.length > 0) {
        const res = createOrUpdateAlert({
          rule,
          title: `UBA Off-Hours Login: ${anomalyEvents[0].user_name || 'user'} on ${anomalyEvents[0].host || 'host'}`,
          description: `User ${anomalyEvents[0].user_name || 'unknown'} authenticated successfully during off-hours UTC window (${offStart}:00-${offEnd}:59 UTC). Classified as suspicious indicator pending user confirmation.`,
          severity: rule.severity,
          confidence: 'tentative',
          verificationTier: 'suspicious_indicator',
          events: anomalyEvents,
          organizationId: effOrgId,
          departmentId: effDeptId,
        });
        triggered.push(res.alert);
        if (res.created) newAlertsCount++;
      }
    }
  }

  return {
    evaluatedEvents: targetEvents.length,
    alertsTriggered: triggered,
    newAlertsCount,
    mitreTechniquesMatched: Array.from(
      new Set(triggered.map((a) => a.mitre_technique).filter(Boolean) as string[])
    ),
  };
}
