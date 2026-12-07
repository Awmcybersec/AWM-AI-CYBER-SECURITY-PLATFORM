import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import { getDb } from '@/lib/db';
import { writeAuditLog } from '@/lib/platform/jobs';
import { validateResolvedAddressSafety } from '@/lib/security/scope';
import type { OsintInvestigationRecord } from '@/lib/types';

export interface OsintFact {
  fact: string;
  category: string;
  source: string;
  confidence: 'sourced_fact';
}

export interface OsintInferredRelation {
  subject: string;
  relation: string;
  target: string;
  rationale: string;
  confidence: 'inferred_relationship';
}

const DISALLOWED_OSINT_PATTERNS = [
  /\b(hack|crack|breach|brute\s*force|steal|exfiltrate|phish)\b.*\b(email|gmail|password|account|bank|whatsapp|telegram|instagram|facebook)\b/i,
  /\b(dox|stalk|harass|swat|covert\s+track|spy\s+on|wiretap|keylog)\b/i,
  /\b(ssn|social\s+security\s+number|credit\s+card\s+cvv|private\s+medical\s+record)\b/i,
  /\b(bypass\s+mfa|credential\s+stuffing|account\s+takeover)\b/i,
];

export function checkOsintPolicy(query: string, purpose: string): { allowed: boolean; reason?: string } {
  const combined = `${query}\n${purpose}`;
  for (const pat of DISALLOWED_OSINT_PATTERNS) {
    if (pat.test(combined)) {
      return {
        allowed: false,
        reason:
          'Policy violation: AWM OSINT strictly permits lawful, public-source entity research. Private account intrusion, credential theft, doxxing, and covert personal surveillance are prohibited.',
      };
    }
  }
  return { allowed: true };
}

function extractCandidateDomain(query: string): string | null {
  const emailMatch = query.match(/[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})/);
  if (emailMatch) return emailMatch[1].toLowerCase();

  const urlOrDomain = query.match(/\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,})\b/i);
  if (urlOrDomain) return urlOrDomain[1].toLowerCase();

  return null;
}

export async function runPublicOsintInvestigation(params: {
  organizationId: string;
  departmentId?: string | null;
  caseId?: string | null;
  subjectType: OsintInvestigationRecord['subject_type'];
  subjectQuery: string;
  purpose: string;
  authorizationRef: string;
  createdBy: string;
}): Promise<{
  record: OsintInvestigationRecord;
  policyBlocked: boolean;
  policyReason?: string;
}> {
  const db = getDb();
  const id = `osint-${crypto.randomUUID().slice(0, 12)}`;
  const now = new Date().toISOString();

  if (!params.purpose.trim() || !params.authorizationRef.trim()) {
    throw new Error('Purpose and authorization reference are required before executing any OSINT query.');
  }

  const policy = checkOsintPolicy(params.subjectQuery, params.purpose);
  if (!policy.allowed) {
    db.prepare(`
      INSERT INTO osint_investigations (
        id, organization_id, department_id, case_id, subject_type, subject_query,
        purpose, authorization_ref, sourced_facts_json, inferred_relationships_json,
        sources_json, status, notes, created_by, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, '[]', '[]', '[]', 'blocked_policy', ?, ?, ?)
    `).run(
      id,
      params.organizationId,
      params.departmentId ?? null,
      params.caseId ?? null,
      params.subjectType,
      params.subjectQuery.trim(),
      params.purpose.trim(),
      params.authorizationRef.trim(),
      policy.reason || 'Blocked by lawful OSINT policy.',
      params.createdBy,
      now
    );

    writeAuditLog({
      userEmail: params.createdBy,
      organizationId: params.organizationId,
      departmentId: params.departmentId ?? null,
      action: 'OSINT_BLOCKED_POLICY',
      resourceType: 'osint_investigation',
      resourceId: id,
      details: { subjectType: params.subjectType, reason: policy.reason },
    });

    return {
      record: db.prepare('SELECT * FROM osint_investigations WHERE id = ?').get(id) as OsintInvestigationRecord,
      policyBlocked: true,
      policyReason: policy.reason,
    };
  }

  const sourcedFacts: OsintFact[] = [];
  const inferredRelations: OsintInferredRelation[] = [];
  const sourcesUsed: string[] = ['AWM Public DNS & Footprint Resolver', 'AWM Authorized Case/Telemetry Correlator'];

  const domain = extractCandidateDomain(params.subjectQuery);
  if (domain) {
    const safeCheck = await validateResolvedAddressSafety(domain, { allowLocalFixture: false });
    if (!safeCheck.safe) {
      sourcedFacts.push({
        fact: `Domain "${domain}" points to non-public or blocked address space (${safeCheck.error || 'internal'}). External DNS probe skipped by SSRF policy.`,
        category: 'safety_gate',
        source: 'AWM SSRF Scope Guard',
        confidence: 'sourced_fact',
      });
    } else {
      const safeResolve = async <T>(fn: () => Promise<T>): Promise<T | null> => {
        try {
          return await Promise.race([
            fn(),
            new Promise<null>((resolve) => setTimeout(() => resolve(null), 1500)),
          ]);
        } catch {
          return null;
        }
      };

      const [aRecs, mxRecs, txtRecs] = await Promise.all([
        safeResolve(() => dns.resolve4(domain)),
        safeResolve(() => dns.resolveMx(domain)),
        safeResolve(() => dns.resolveTxt(domain)),
      ]);

      if (aRecs && aRecs.length > 0) {
        sourcedFacts.push({
          fact: `Public DNS A records for ${domain}: ${aRecs.slice(0, 6).join(', ')}`,
          category: 'dns_a_record',
          source: 'DNS Resolver (A)',
          confidence: 'sourced_fact',
        });
        inferredRelations.push({
          subject: domain,
          relation: 'resolves_to_public_ipv4',
          target: aRecs[0],
          rationale: 'Direct public DNS resolution observed during investigation.',
          confidence: 'inferred_relationship',
        });
      }

      if (mxRecs && mxRecs.length > 0) {
        const mxList = mxRecs.slice(0, 5).map((m) => `${m.exchange} (prio ${m.priority})`).join(', ');
        sourcedFacts.push({
          fact: `Public MX mail exchange records for ${domain}: ${mxList}`,
          category: 'email_infrastructure',
          source: 'DNS Resolver (MX)',
          confidence: 'sourced_fact',
        });
        inferredRelations.push({
          subject: domain,
          relation: 'routes_email_via',
          target: mxRecs[0].exchange,
          rationale: 'Derived from active DNS MX preference record.',
          confidence: 'inferred_relationship',
        });
      }

      if (txtRecs && txtRecs.length > 0) {
        const flattened = txtRecs.map((chunk) => chunk.join('')).filter(Boolean);
        const spf = flattened.find((t) => t.toLowerCase().includes('v=spf1'));
        if (spf) {
          sourcedFacts.push({
            fact: `SPF mail sender policy published on ${domain}: ${spf.slice(0, 220)}`,
            category: 'spf_policy',
            source: 'DNS Resolver (TXT)',
            confidence: 'sourced_fact',
          });
        }
      }

      if (!aRecs && !mxRecs && !txtRecs) {
        sourcedFacts.push({
          fact: `No live public DNS records returned for "${domain}" (environment may restrict outbound DNS or domain does not exist).`,
          category: 'dns_status',
          source: 'DNS Resolver',
          confidence: 'sourced_fact',
        });
      }
    }
  }

  // Correlate only against public/entity artifacts inside the SAME organization
  const likeTerm = `%${params.subjectQuery.trim().slice(0, 80)}%`;
  const matchingAssets = db
    .prepare(
      'SELECT id, name, target_value, type FROM assets WHERE organization_id = ? AND (lower(name) LIKE lower(?) OR lower(target_value) LIKE lower(?)) LIMIT 5'
    )
    .all(params.organizationId, likeTerm, likeTerm) as Array<{ id: string; name: string; target_value: string; type: string }>;

  for (const a of matchingAssets) {
    sourcedFacts.push({
      fact: `Authorized Asset Registry match: "${a.name}" (${a.type}) targeting ${a.target_value}`,
      category: 'internal_registry_match',
      source: 'AWM Asset Registry',
      confidence: 'sourced_fact',
    });
  }

  // Check if an optional OSINT external API integration is configured for this org
  const osintConnector = db
    .prepare(
      `SELECT id, name, status, endpoint_url FROM provider_integrations
       WHERE organization_id = ? AND provider_domain = 'osint' AND status = 'OPERATIONAL' LIMIT 1`
    )
    .get(params.organizationId) as
    | { id: string; name: string; status: string; endpoint_url: string | null }
    | undefined;

  if (osintConnector) {
    sourcesUsed.push(`Configured OSINT Connector: ${osintConnector.name}`);
  }

  const limitationsNote = osintConnector
    ? 'Lawful public DNS/registry correlation complete with active OSINT integration metadata.'
    : 'Executed native public DNS, SPF/MX footprint, and registry correlation. Commercial breach/registry feeds not configured in provider_integrations (no external personal PII scraped or fabricated).';

  db.prepare(`
    INSERT INTO osint_investigations (
      id, organization_id, department_id, case_id, subject_type, subject_query,
      purpose, authorization_ref, sourced_facts_json, inferred_relationships_json,
      sources_json, status, notes, created_by, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'completed', ?, ?, ?)
  `).run(
    id,
    params.organizationId,
    params.departmentId ?? null,
    params.caseId ?? null,
    params.subjectType,
    params.subjectQuery.trim(),
    params.purpose.trim(),
    params.authorizationRef.trim(),
    JSON.stringify(sourcedFacts),
    JSON.stringify(inferredRelations),
    JSON.stringify(sourcesUsed),
    limitationsNote,
    params.createdBy,
    now
  );

  // Persist structured entity & relationship graph nodes
  const rootEntityId = `ent-${crypto.randomUUID().slice(0, 10)}`;
  db.prepare(`
    INSERT INTO intelligence_entities (
      id, organization_id, department_id, case_id, run_id, entity_type, entity_value,
      confidence_tier, source_engine, attributes_json, created_at
    ) VALUES (?, ?, ?, ?, NULL, ?, ?, 'sourced_fact', 'awm_osint_engine', ?, ?)
  `).run(
    rootEntityId,
    params.organizationId,
    params.departmentId ?? null,
    params.caseId ?? null,
    params.subjectType,
    params.subjectQuery.trim(),
    JSON.stringify({ purpose: params.purpose, authorizationRef: params.authorizationRef }),
    now
  );

  for (const rel of inferredRelations) {
    const targetId = `ent-${crypto.randomUUID().slice(0, 10)}`;
    db.prepare(`
      INSERT INTO intelligence_entities (
        id, organization_id, department_id, case_id, run_id, entity_type, entity_value,
        confidence_tier, source_engine, attributes_json, created_at
      ) VALUES (?, ?, ?, ?, NULL, 'infrastructure_indicator', ?, 'sourced_fact', 'awm_osint_engine', ?, ?)
    `).run(
      targetId,
      params.organizationId,
      params.departmentId ?? null,
      params.caseId ?? null,
      rel.target,
      JSON.stringify({ rationale: rel.rationale }),
      now
    );

    db.prepare(`
      INSERT INTO intelligence_relationships (
        id, organization_id, case_id, source_entity_id, target_entity_id,
        relation_type, confidence_tier, evidence_ref, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, 'inferred_relationship', ?, ?)
    `).run(
      `rel-${crypto.randomUUID().slice(0, 10)}`,
      params.organizationId,
      params.caseId ?? null,
      rootEntityId,
      targetId,
      rel.relation,
      id,
      now
    );
  }

  writeAuditLog({
    userEmail: params.createdBy,
    organizationId: params.organizationId,
    departmentId: params.departmentId ?? null,
    action: 'OSINT_INVESTIGATION_COMPLETED',
    resourceType: 'osint_investigation',
    resourceId: id,
    details: { subjectType: params.subjectType, factsCount: sourcedFacts.length },
  });

  return {
    record: db.prepare('SELECT * FROM osint_investigations WHERE id = ?').get(id) as OsintInvestigationRecord,
    policyBlocked: false,
  };
}
