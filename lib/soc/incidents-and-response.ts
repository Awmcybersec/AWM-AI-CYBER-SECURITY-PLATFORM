import crypto from 'node:crypto';
import { getDb } from '@/lib/db';
import { addNotification, writeAuditLog } from '@/lib/platform/jobs';
import { redactSensitiveData, redactSensitiveText } from '@/lib/security/redaction';
import type {
  AssetRecord,
  Severity,
  SocAlertRecord,
  SocEventRecord,
  SocForensicArtifactRecord,
  SocIncidentRecord,
  SocResponseActionRecord,
  SocResponseActionType,
  SocTimelineEntry,
} from '@/lib/types';

function computeSeverityPriority(severity: Severity): SocIncidentRecord['priority'] {
  if (severity === 'critical') return 'p1';
  if (severity === 'high') return 'p2';
  if (severity === 'medium') return 'p3';
  return 'p4';
}

export function getSocBlockedIpsSettingKey(organizationId?: string | null): string {
  return organizationId && organizationId !== 'org-default-enterprise'
    ? `soc_blocked_ips:${organizationId}`
    : 'soc_blocked_ips';
}

export function buildIncidentTimeline(params: {
  alertIds: string[];
  incidentId?: string;
  organizationId?: string;
}): {
  timeline: SocTimelineEntry[];
  hosts: string[];
  users: string[];
  mitreTechniques: string[];
  linkedFindingIds: string[];
  evidenceHashes: string[];
} {
  const db = getDb();
  const timeline: SocTimelineEntry[] = [];
  const hosts = new Set<string>();
  const users = new Set<string>();
  const mitre = new Set<string>();
  const linkedFindings = new Set<string>();
  const evidenceHashes = new Set<string>();
  const eventIds = new Set<string>();
  const effOrgId = params.organizationId;

  if (params.alertIds.length > 0) {
    const ph = params.alertIds.map(() => '?').join(',');
    const alerts = (
      effOrgId
        ? db.prepare(`SELECT * FROM soc_alerts WHERE id IN (${ph}) AND organization_id = ?`).all(...params.alertIds, effOrgId)
        : db.prepare(`SELECT * FROM soc_alerts WHERE id IN (${ph})`).all(...params.alertIds)
    ) as SocAlertRecord[];

    for (const al of alerts) {
      if (al.host) hosts.add(al.host);
      if (al.user_name) users.add(al.user_name);
      if (al.mitre_technique) mitre.add(al.mitre_technique);
      timeline.push({
        timestamp: al.created_at,
        source: 'alert',
        reference_id: al.id,
        title: `Alert [${al.severity.toUpperCase()}]: ${al.title}`,
        detail: `${al.verification_tier} — ${al.description}`,
        mitre_technique: al.mitre_technique,
      });

      const eIds = JSON.parse(al.event_ids_json || '[]') as string[];
      for (const eid of eIds) eventIds.add(eid);

      const fIds = JSON.parse(al.linked_finding_ids_json || '[]') as string[];
      for (const fid of fIds) {
        linkedFindings.add(fid);
        timeline.push({
          timestamp: al.created_at,
          source: 'pentest_correlation',
          reference_id: fid,
          title: 'Correlated Pentesting Finding',
          detail: `SOC alert ${al.id} correlates with native AWM pentest finding ${fid} on the same target/component.`,
        });
      }
    }
  }

  if (eventIds.size > 0) {
    const idList = Array.from(eventIds).slice(0, 60);
    const ph = idList.map(() => '?').join(',');
    const events = (
      effOrgId
        ? db.prepare(`SELECT * FROM soc_events WHERE id IN (${ph}) AND organization_id = ? ORDER BY timestamp ASC`).all(...idList, effOrgId)
        : db.prepare(`SELECT * FROM soc_events WHERE id IN (${ph}) ORDER BY timestamp ASC`).all(...idList)
    ) as SocEventRecord[];
    for (const ev of events) {
      if (ev.host) hosts.add(ev.host);
      if (ev.user_name) users.add(ev.user_name);
      if (ev.mitre_technique) mitre.add(ev.mitre_technique);
      evidenceHashes.add(ev.raw_hash_sha256);
      timeline.push({
        timestamp: ev.timestamp,
        source: 'event',
        reference_id: ev.id,
        title: `${ev.source_type} (${ev.action || ev.category})`,
        detail: ev.command_line || ev.url || ev.raw_log.slice(0, 200),
        mitre_technique: ev.mitre_technique,
      });
    }
  }

  if (params.incidentId) {
    const artifacts = (
      effOrgId
        ? db
            .prepare('SELECT * FROM soc_forensic_artifacts WHERE incident_id = ? AND organization_id = ?')
            .all(params.incidentId, effOrgId)
        : db.prepare('SELECT * FROM soc_forensic_artifacts WHERE incident_id = ?').all(params.incidentId)
    ) as SocForensicArtifactRecord[];
    for (const art of artifacts) {
      evidenceHashes.add(art.sha256_hash);
      timeline.push({
        timestamp: art.collected_at,
        source: 'forensics',
        reference_id: art.id,
        title: `Forensic Artifact: ${art.title}`,
        detail: `SHA-256: ${art.sha256_hash}`,
      });
    }

    const responses = (
      effOrgId
        ? db
            .prepare('SELECT * FROM soc_response_actions WHERE incident_id = ? AND organization_id = ?')
            .all(params.incidentId, effOrgId)
        : db.prepare('SELECT * FROM soc_response_actions WHERE incident_id = ?').all(params.incidentId)
    ) as SocResponseActionRecord[];
    for (const r of responses) {
      timeline.push({
        timestamp: r.executed_at || r.created_at,
        source: 'response',
        reference_id: r.id,
        title: `Response Action: ${r.action_type} (${r.status})`,
        detail: `Target: ${r.target_entity} | Notes: ${r.result_notes || 'Pending approval'}`,
      });
    }
  }

  timeline.sort((a, b) => a.timestamp.localeCompare(b.timestamp));

  return {
    timeline,
    hosts: Array.from(hosts),
    users: Array.from(users),
    mitreTechniques: Array.from(mitre),
    linkedFindingIds: Array.from(linkedFindings),
    evidenceHashes: Array.from(evidenceHashes),
  };
}

export function createSocIncident(params: {
  title: string;
  summary: string;
  severity: Severity;
  alertIds: string[];
  assignedTo?: string | null;
  createdBy: string;
  organizationId?: string;
  departmentId?: string | null;
}): SocIncidentRecord {
  const db = getDb();
  const effOrgId = params.organizationId || 'org-default-enterprise';
  const effDeptId = params.departmentId ?? null;

  if (params.alertIds.length > 0) {
    const ph = params.alertIds.map(() => '?').join(',');
    const alertRows = db
      .prepare(`SELECT id, organization_id, department_id FROM soc_alerts WHERE id IN (${ph})`)
      .all(...params.alertIds) as Array<{ id: string; organization_id?: string | null; department_id?: string | null }>;
    for (const al of alertRows) {
      if (al.organization_id && al.organization_id !== effOrgId) {
        throw new Error('Cross-organization tenant isolation blocks linking another tenant alert to this incident.');
      }
      if (effDeptId && al.department_id && al.department_id !== effDeptId) {
        throw new Error('Department isolation blocks linking an alert from another department.');
      }
    }
  }

  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  const built = redactSensitiveData(
    buildIncidentTimeline({ alertIds: params.alertIds, organizationId: effOrgId }),
    { includePersonalData: true }
  );
  const title = redactSensitiveText(params.title, { includePersonalData: true });
  const summary = redactSensitiveText(params.summary, { includePersonalData: true });

  db.prepare(`
    INSERT INTO soc_incidents (
      id, organization_id, department_id, title, summary, severity, status, priority, assigned_to,
      affected_hosts_json, affected_users_json, mitre_techniques_json,
      alert_ids_json, linked_finding_ids_json, timeline_json, evidence_hashes_json,
      created_by, created_at, updated_at, closed_at
    ) VALUES (?, ?, ?, ?, ?, ?, 'new', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
  `).run(
    id,
    effOrgId,
    effDeptId,
    title,
    summary,
    params.severity,
    computeSeverityPriority(params.severity),
    params.assignedTo ?? null,
    JSON.stringify(built.hosts),
    JSON.stringify(built.users),
    JSON.stringify(built.mitreTechniques),
    JSON.stringify(params.alertIds),
    JSON.stringify(built.linkedFindingIds),
    JSON.stringify(built.timeline),
    JSON.stringify(built.evidenceHashes),
    params.createdBy,
    now,
    now
  );

  if (params.alertIds.length > 0) {
    const updateAlert = db.prepare(
      "UPDATE soc_alerts SET incident_id = ?, status = CASE WHEN status = 'new' THEN 'escalated' ELSE status END, updated_at = ? WHERE id = ? AND organization_id = ?"
    );
    for (const aid of params.alertIds) {
      updateAlert.run(id, now, aid, effOrgId);
    }
  }

  addNotification({
    title: `SOC Incident Created (${params.severity.toUpperCase()})`,
    message: params.title,
    severity: params.severity,
    linkView: 'soc_operations',
    organizationId: effOrgId,
    departmentId: effDeptId,
  });

  return db.prepare('SELECT * FROM soc_incidents WHERE id = ?').get(id) as SocIncidentRecord;
}

export function refreshIncidentTimeline(incidentId: string, organizationId?: string): SocIncidentRecord {
  const db = getDb();
  const inc = db.prepare('SELECT * FROM soc_incidents WHERE id = ?').get(incidentId) as SocIncidentRecord | undefined;
  if (!inc) throw new Error('Incident not found');
  if (organizationId && inc.organization_id && inc.organization_id !== organizationId) {
    throw new Error('Cross-organization tenant isolation blocks access to this incident.');
  }
  const alertIds = JSON.parse(inc.alert_ids_json || '[]') as string[];
  const built = redactSensitiveData(
    buildIncidentTimeline({
      alertIds,
      incidentId,
      organizationId: inc.organization_id || organizationId,
    }),
    { includePersonalData: true }
  );
  const now = new Date().toISOString();

  db.prepare(`
    UPDATE soc_incidents
    SET affected_hosts_json = ?,
        affected_users_json = ?,
        mitre_techniques_json = ?,
        linked_finding_ids_json = ?,
        timeline_json = ?,
        evidence_hashes_json = ?,
        updated_at = ?
    WHERE id = ?
  `).run(
    JSON.stringify(built.hosts),
    JSON.stringify(built.users),
    JSON.stringify(built.mitreTechniques),
    JSON.stringify(built.linkedFindingIds),
    JSON.stringify(built.timeline),
    JSON.stringify(built.evidenceHashes),
    now,
    incidentId
  );

  return db.prepare('SELECT * FROM soc_incidents WHERE id = ?').get(incidentId) as SocIncidentRecord;
}

export function requestSocResponseAction(params: {
  incidentId?: string | null;
  alertId?: string | null;
  actionType: SocResponseActionType;
  targetEntity: string;
  parameters?: Record<string, unknown>;
  executionMode: 'dry_run' | 'controlled_local' | 'external_connector';
  rollbackPlan: string;
  requestedBy: string;
  requestedById?: string;
  organizationId?: string;
  departmentId?: string | null;
  ipAddress?: string;
}): SocResponseActionRecord {
  const db = getDb();
  const effOrgId = params.organizationId || 'org-default-enterprise';
  const effDeptId = params.departmentId ?? null;

  if (params.incidentId) {
    const inc = db
      .prepare('SELECT organization_id, department_id FROM soc_incidents WHERE id = ?')
      .get(params.incidentId) as { organization_id?: string | null; department_id?: string | null } | undefined;
    if (inc && inc.organization_id && inc.organization_id !== effOrgId) {
      throw new Error('Cross-organization tenant isolation blocks response action against another tenant incident.');
    }
    if (inc && effDeptId && inc.department_id && inc.department_id !== effDeptId) {
      throw new Error('Department isolation blocks response action against another department incident.');
    }
  }
  if (params.alertId) {
    const al = db
      .prepare('SELECT organization_id, department_id FROM soc_alerts WHERE id = ?')
      .get(params.alertId) as { organization_id?: string | null; department_id?: string | null } | undefined;
    if (al && al.organization_id && al.organization_id !== effOrgId) {
      throw new Error('Cross-organization tenant isolation blocks response action against another tenant alert.');
    }
    if (al && effDeptId && al.department_id && al.department_id !== effDeptId) {
      throw new Error('Department isolation blocks response action against another department alert.');
    }
  }

  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  const dryRun = params.executionMode === 'dry_run' ? 1 : 0;

  const defaultAsset = db
    .prepare('SELECT id FROM assets WHERE organization_id = ? LIMIT 1')
    .get(effOrgId) as Pick<AssetRecord, 'id'> | undefined;
  const approvalId = defaultAsset ? crypto.randomUUID() : null;

  if (approvalId && defaultAsset) {
    db.prepare(`
      INSERT INTO approvals (
        id, asset_id, organization_id, department_id, engine_id, requested_by, approved_by, status,
        scope_summary, justification, expires_at, created_at, decided_at
      ) VALUES (?, ?, ?, ?, 'soc_response', ?, NULL, 'pending', ?, ?, ?, ?, NULL)
    `).run(
      approvalId,
      defaultAsset.id,
      effOrgId,
      effDeptId,
      params.requestedBy,
      `${params.actionType} targeting ${params.targetEntity}`,
      `SOC Incident Response (${params.executionMode}): ${params.rollbackPlan}`,
      new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString(),
      now
    );
  }

  db.prepare(`
    INSERT INTO soc_response_actions (
      id, organization_id, department_id, incident_id, alert_id, action_type, target_entity, parameters_json,
      execution_mode, dry_run, status, approval_id, requested_by, approved_by,
      rollback_plan, rollback_status, result_notes, executed_at, rolled_back_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending_approval', ?, ?, NULL, ?, 'available', NULL, NULL, NULL, ?)
  `).run(
    id,
    effOrgId,
    effDeptId,
    params.incidentId ?? null,
    params.alertId ?? null,
    params.actionType,
    params.targetEntity,
    JSON.stringify(params.parameters || {}),
    params.executionMode,
    dryRun,
    approvalId,
    params.requestedBy,
    params.rollbackPlan,
    now
  );

  writeAuditLog({
    userId: params.requestedById ?? null,
    userEmail: params.requestedBy,
    organizationId: effOrgId,
    departmentId: effDeptId,
    action: 'SOC_RESPONSE_REQUESTED',
    resourceType: 'soc_response_action',
    resourceId: id,
    details: {
      actionType: params.actionType,
      targetEntity: params.targetEntity,
      executionMode: params.executionMode,
      approvalId,
    },
    ipAddress: params.ipAddress,
  });

  return db.prepare('SELECT * FROM soc_response_actions WHERE id = ?').get(id) as SocResponseActionRecord;
}

export function decideSocResponseAction(params: {
  actionId: string;
  decision: 'approved' | 'rejected';
  decidedBy: string;
  decidedById?: string;
  organizationId?: string;
  ipAddress?: string;
}): SocResponseActionRecord {
  const db = getDb();
  const action = db
    .prepare('SELECT * FROM soc_response_actions WHERE id = ?')
    .get(params.actionId) as SocResponseActionRecord | undefined;
  if (!action) throw new Error('Response action not found');
  if (params.organizationId && action.organization_id && action.organization_id !== params.organizationId) {
    throw new Error('Cross-organization tenant isolation blocks deciding another tenant response action.');
  }

  const now = new Date().toISOString();
  db.prepare(
    'UPDATE soc_response_actions SET status = ?, approved_by = ? WHERE id = ?'
  ).run(params.decision, params.decidedBy, action.id);

  if (action.approval_id) {
    db.prepare(
      'UPDATE approvals SET status = ?, approved_by = ?, decided_at = ? WHERE id = ?'
    ).run(params.decision, params.decidedBy, now, action.approval_id);
  }

  writeAuditLog({
    userId: params.decidedById ?? null,
    userEmail: params.decidedBy,
    organizationId: action.organization_id ?? params.organizationId ?? null,
    departmentId: action.department_id ?? null,
    action: `SOC_RESPONSE_${params.decision.toUpperCase()}`,
    resourceType: 'soc_response_action',
    resourceId: action.id,
    details: { actionType: action.action_type, targetEntity: action.target_entity },
    ipAddress: params.ipAddress,
  });

  return db.prepare('SELECT * FROM soc_response_actions WHERE id = ?').get(action.id) as SocResponseActionRecord;
}

export function executeSocResponseAction(params: {
  actionId: string;
  actorEmail: string;
  actorId?: string;
  organizationId?: string;
  ipAddress?: string;
}): SocResponseActionRecord {
  const db = getDb();
  const action = db
    .prepare('SELECT * FROM soc_response_actions WHERE id = ?')
    .get(params.actionId) as SocResponseActionRecord | undefined;
  if (!action) throw new Error('Response action not found');
  if (params.organizationId && action.organization_id && action.organization_id !== params.organizationId) {
    throw new Error('Cross-organization tenant isolation blocks executing another tenant response action.');
  }

  if (action.status !== 'approved' || !action.approved_by) {
    throw new Error('Human Lead/Admin approval is strictly required before executing any SOC response action.');
  }

  const actionOrgId = action.organization_id || params.organizationId || 'org-default-enterprise';
  const now = new Date().toISOString();
  let nextStatus: SocResponseActionRecord['status'] = 'simulated';
  let resultNotes = '';

  if (action.execution_mode === 'dry_run' || action.dry_run === 1) {
    nextStatus = 'simulated';
    resultNotes = `DRY-RUN VALIDATED by ${params.actorEmail}: Playbook "${action.action_type}" prepared for target "${action.target_entity}" with rollback plan "${action.rollback_plan}". No external production infrastructure was altered.`;
  } else if (action.execution_mode === 'controlled_local') {
    if (action.action_type === 'account_disabling') {
      const targetUser = db
        .prepare(
          `SELECT u.id, u.email
           FROM users u
           WHERE (lower(u.email) = lower(?) OR lower(u.name) = lower(?))
             AND (
               u.organization_id = ?
               OR EXISTS (SELECT 1 FROM tenant_memberships tm WHERE tm.user_id = u.id AND tm.organization_id = ? AND tm.status = 'active')
             )
           LIMIT 1`
        )
        .get(action.target_entity, action.target_entity, actionOrgId, actionOrgId) as
        | { id: string; email: string }
        | undefined;
      if (targetUser) {
        const revoked = db.prepare('DELETE FROM sessions WHERE user_id = ?').run(targetUser.id);
        nextStatus = 'executed';
        resultNotes = `Executed local session containment: revoked ${revoked.changes} active session(s) for user ${targetUser.email}.`;
      } else {
        nextStatus = 'blocked_no_connector';
        resultNotes = `Target account "${action.target_entity}" is external to tenant directory; active AD/IdP connector required.`;
      }
    } else if (action.action_type === 'ip_blocking' || action.action_type === 'firewall_rule_change') {
      const settingKey = getSocBlockedIpsSettingKey(actionOrgId);
      const existingRaw = db
        .prepare('SELECT value_json FROM platform_settings WHERE key = ?')
        .get(settingKey) as { value_json: string } | undefined;
      const blockedList = existingRaw ? (JSON.parse(existingRaw.value_json) as string[]) : [];
      if (!blockedList.includes(action.target_entity)) blockedList.push(action.target_entity);
      db.prepare(
        'INSERT OR REPLACE INTO platform_settings (key, value_json, updated_at) VALUES (?, ?, ?)'
      ).run(settingKey, JSON.stringify(blockedList), now);
      nextStatus = 'executed';
      resultNotes = `Recorded ${action.target_entity} in tenant SOC containment blocklist (${blockedList.length} total blocked targets). Kernel netfilter/external firewall push requires an attached edge firewall connector.`;
    } else {
      nextStatus = 'blocked_no_connector';
      resultNotes = `Action "${action.action_type}" targets remote host "${action.target_entity}". No active remote EDR/host agent connector is attached; cannot truthfully claim remote host containment.`;
    }
  } else {
    nextStatus = 'blocked_no_connector';
    resultNotes = `External connector execution requested for "${action.target_entity}", but no live external EDR/SOAR webhook connector is paired.`;
  }

  db.prepare(`
    UPDATE soc_response_actions
    SET status = ?, result_notes = ?, executed_at = ?
    WHERE id = ?
  `).run(nextStatus, resultNotes, now, action.id);

  if (action.incident_id && (nextStatus === 'executed' || nextStatus === 'simulated')) {
    refreshIncidentTimeline(action.incident_id, actionOrgId);
  }

  writeAuditLog({
    userId: params.actorId ?? null,
    userEmail: params.actorEmail,
    organizationId: actionOrgId,
    departmentId: action.department_id ?? null,
    action: `SOC_RESPONSE_${nextStatus.toUpperCase()}`,
    resourceType: 'soc_response_action',
    resourceId: action.id,
    details: {
      actionType: action.action_type,
      targetEntity: action.target_entity,
      mode: action.execution_mode,
      resultNotes,
    },
    ipAddress: params.ipAddress,
  });

  return db.prepare('SELECT * FROM soc_response_actions WHERE id = ?').get(action.id) as SocResponseActionRecord;
}

export function rollbackSocResponseAction(params: {
  actionId: string;
  actorEmail: string;
  actorId?: string;
  organizationId?: string;
  ipAddress?: string;
}): SocResponseActionRecord {
  const db = getDb();
  const action = db
    .prepare('SELECT * FROM soc_response_actions WHERE id = ?')
    .get(params.actionId) as SocResponseActionRecord | undefined;
  if (!action) throw new Error('Response action not found');
  if (params.organizationId && action.organization_id && action.organization_id !== params.organizationId) {
    throw new Error('Cross-organization tenant isolation blocks rolling back another tenant response action.');
  }

  const actionOrgId = action.organization_id || params.organizationId || 'org-default-enterprise';
  const now = new Date().toISOString();
  if (action.action_type === 'ip_blocking' || action.action_type === 'firewall_rule_change') {
    const settingKey = getSocBlockedIpsSettingKey(actionOrgId);
    const existingRaw = db
      .prepare('SELECT value_json FROM platform_settings WHERE key = ?')
      .get(settingKey) as { value_json: string } | undefined;
    const blockedList = existingRaw ? (JSON.parse(existingRaw.value_json) as string[]) : [];
    const filtered = blockedList.filter((ip) => ip !== action.target_entity);
    db.prepare(
      'INSERT OR REPLACE INTO platform_settings (key, value_json, updated_at) VALUES (?, ?, ?)'
    ).run(settingKey, JSON.stringify(filtered), now);
  }

  db.prepare(`
    UPDATE soc_response_actions
    SET status = 'rolled_back',
        rollback_status = 'rolled_back',
        rolled_back_at = ?,
        result_notes = COALESCE(result_notes, '') || ?
    WHERE id = ?
  `).run(now, ` [ROLLED BACK by ${params.actorEmail} at ${now}]`, action.id);

  writeAuditLog({
    userId: params.actorId ?? null,
    userEmail: params.actorEmail,
    organizationId: actionOrgId,
    departmentId: action.department_id ?? null,
    action: 'SOC_RESPONSE_ROLLED_BACK',
    resourceType: 'soc_response_action',
    resourceId: action.id,
    details: { actionType: action.action_type, targetEntity: action.target_entity },
    ipAddress: params.ipAddress,
  });

  if (action.incident_id) {
    refreshIncidentTimeline(action.incident_id, actionOrgId);
  }

  return db.prepare('SELECT * FROM soc_response_actions WHERE id = ?').get(action.id) as SocResponseActionRecord;
}
