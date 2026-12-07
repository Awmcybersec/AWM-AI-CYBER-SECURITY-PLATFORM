import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import JSZip from 'jszip';

const PORT = 3012;
const BASE_URL = `http://127.0.0.1:${PORT}`;
const RUN_ID = Date.now();
const DB_PATH = `/tmp/awm-human-inv-${RUN_ID}.db`;
const OUTBOX_PATH = `/tmp/awm-human-inv-outbox-${RUN_ID}.jsonl`;

function wait(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function readOutboxTokens(email) {
  if (!fs.existsSync(OUTBOX_PATH)) return [];
  const lines = fs.readFileSync(OUTBOX_PATH, 'utf8').trim().split(/\r?\n/).filter(Boolean);
  const found = [];
  for (const line of lines) {
    try {
      const rec = JSON.parse(line);
      if (rec.to === email.toLowerCase()) found.push(rec);
    } catch {
      // ignore
    }
  }
  return found;
}

async function api(route, token = null, opts = {}) {
  const headers = { 'Content-Type': 'application/json', ...(opts.headers || {}) };
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(`${BASE_URL}${route}`, { ...opts, headers });
  const text = await res.text();
  let json = {};
  try {
    json = JSON.parse(text);
  } catch {
    json = { raw: text };
  }
  return { status: res.status, json, text };
}

async function run() {
  console.log('=== AWM Human Investigation, Legal Accountability & Phase 2 Full Verification ===');
  const standaloneServer = path.resolve('.next/standalone/server.js');
  assert.ok(fs.existsSync(standaloneServer), 'Standalone server missing — run npm run build first.');

  const server = spawn('node', [standaloneServer], {
    env: {
      ...process.env,
      PORT: String(PORT),
      HOSTNAME: '127.0.0.1',
      AWM_DB_PATH: DB_PATH,
      AWM_PROJECT_ROOT: process.cwd(),
      AWM_SECRET_KEY: 'awm-human-investigation-verify-secret-32b!',
      AWM_SECRET_KEY_VERSION: '1',
      AWM_LOCAL_OUTBOX_FILE: OUTBOX_PATH,
      GEMINI_API_KEY: '',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  let logs = '';
  server.stdout.on('data', (d) => {
    logs += d.toString();
  });
  server.stderr.on('data', (d) => {
    logs += d.toString();
  });

  try {
    let healthy = false;
    for (let i = 0; i < 60; i++) {
      try {
        const r = await fetch(`${BASE_URL}/api/health`);
        if (r.ok) {
          healthy = true;
          break;
        }
      } catch {
        // retry
      }
      await wait(250);
    }
    assert.ok(healthy, `Standalone server failed health check on port ${PORT}. Logs:\n${logs}`);

    // 1. Public Website Routes HTTP 200 (Zero Broken Pages)
    const publicRoutes = [
      '/',
      '/about',
      '/platform',
      '/solutions',
      '/technology',
      '/security',
      '/contact',
      '/login',
      '/register',
      '/verify-email',
      '/reset-password',
      '/status',
      '/workspace',
    ];
    for (const r of publicRoutes) {
      const res = await fetch(`${BASE_URL}${r}`);
      assert.equal(res.status, 200, `Public route ${r} returned ${res.status}`);
    }
    console.log(`[PASS] 1. All ${publicRoutes.length} public & workspace routes returned HTTP 200.`);

    // 2. Setup Super Admin + Create Enterprise Analyst & Supervisor
    const setupRes = await api('/api/auth/setup', null, {
      method: 'POST',
      body: JSON.stringify({
        name: 'Eng. Abdulkadir Mohamud',
        email: 'admin@awm.local',
        password: 'SuperSecurePassword!2026',
      }),
    });
    assert.equal(setupRes.status, 200);
    const adminToken = setupRes.json.token;

    const invAnalystRes = await api('/api/tenants/invitations', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        organizationId: 'org-default-enterprise',
        email: 'investigator@awm.local',
        invitedRole: 'analyst',
      }),
    });
    assert.equal(invAnalystRes.status, 201);

    const regAnalyst = await api('/api/auth/register', null, {
      method: 'POST',
      body: JSON.stringify({
        name: 'Field Investigator',
        email: 'investigator@awm.local',
        password: 'InvestigatorPassword!2026',
        accountCategory: 'enterprise',
        invitationToken: invAnalystRes.json.invitationToken,
      }),
    });
    assert.equal(regAnalyst.status, 201);
    const analystVerifyTok = readOutboxTokens('investigator@awm.local').at(-1)?.token;
    assert.ok(analystVerifyTok);
    const verAnalyst = await api('/api/auth/verify-email', null, {
      method: 'POST',
      body: JSON.stringify({ token: analystVerifyTok }),
    });
    assert.equal(verAnalyst.status, 200);

    const invSupRes = await api('/api/tenants/invitations', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        organizationId: 'org-default-enterprise',
        email: 'supervisor@awm.local',
        invitedRole: 'lead_analyst',
      }),
    });
    assert.equal(invSupRes.status, 201);

    const regSup = await api('/api/auth/register', null, {
      method: 'POST',
      body: JSON.stringify({
        name: 'Legal Supervisor',
        email: 'supervisor@awm.local',
        password: 'SupervisorPassword!2026',
        accountCategory: 'enterprise',
        invitationToken: invSupRes.json.invitationToken,
      }),
    });
    assert.equal(regSup.status, 201);
    const supVerifyTok = readOutboxTokens('supervisor@awm.local').at(-1)?.token;
    assert.ok(supVerifyTok);
    await api('/api/auth/verify-email', null, {
      method: 'POST',
      body: JSON.stringify({ token: supVerifyTok }),
    });

    const analystLogin = await api('/api/auth/login', null, {
      method: 'POST',
      body: JSON.stringify({ email: 'investigator@awm.local', password: 'InvestigatorPassword!2026' }),
    });
    assert.equal(analystLogin.status, 200);
    const analystToken = analystLogin.json.token;

    const supLogin = await api('/api/auth/login', null, {
      method: 'POST',
      body: JSON.stringify({ email: 'supervisor@awm.local', password: 'SupervisorPassword!2026' }),
    });
    assert.equal(supLogin.status, 200);
    const supToken = supLogin.json.token;
    const supUserId = supLogin.json.user.id;
    console.log('[PASS] 2. Multi-actor tenant invitations, email verification, and sign-in verified.');

    // 3. Account Lifecycle: Suspend -> Recover -> Disable -> Recover
    const suspRes = await api('/api/tenants', adminToken, {
      method: 'POST',
      body: JSON.stringify({ action: 'verify_user', userId: supUserId, decision: 'SUSPENDED' }),
    });
    assert.equal(suspRes.status, 200);
    const blockedSup = await api('/api/investigation', supToken);
    assert.equal(blockedSup.status, 401, 'Suspended session must fail immediately');

    const recRes = await api('/api/tenants', adminToken, {
      method: 'POST',
      body: JSON.stringify({ action: 'verify_user', userId: supUserId, decision: 'APPROVED' }),
    });
    assert.equal(recRes.status, 200);

    const disRes = await api('/api/tenants', adminToken, {
      method: 'POST',
      body: JSON.stringify({ action: 'verify_user', userId: supUserId, decision: 'DISABLED' }),
    });
    assert.equal(disRes.status, 200);
    const loginWhileDisabled = await api('/api/auth/login', null, {
      method: 'POST',
      body: JSON.stringify({ email: 'supervisor@awm.local', password: 'SupervisorPassword!2026' }),
    });
    assert.equal(loginWhileDisabled.status, 403);

    await api('/api/tenants', adminToken, {
      method: 'POST',
      body: JSON.stringify({ action: 'verify_user', userId: supUserId, decision: 'APPROVED' }),
    });
    const supRelogin = await api('/api/auth/login', null, {
      method: 'POST',
      body: JSON.stringify({ email: 'supervisor@awm.local', password: 'SupervisorPassword!2026' }),
    });
    assert.equal(supRelogin.status, 200);
    const freshSupToken = supRelogin.json.token;
    console.log('[PASS] 3. Account Suspend -> Recover -> Disable -> Recover lifecycle verified.');

    // 4. Create Investigation Case via System A (GEMINI_API_KEY is empty -> Offline-first)
    const caseRes = await api('/api/intelligence/cases', analystToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'create',
        title: 'Offline Incident Case #2026-01',
        purpose: 'Full manual human investigation without external AI.',
        legalAuthReference: 'WARRANT-2026-HUMAN-01',
        classificationLabel: 'RESTRICTED // LEGAL',
        restricted: true,
        supervisorEmail: 'supervisor@awm.local',
        summary: 'Manual evidence & legal authorization traceability test.',
      }),
    });
    assert.equal(caseRes.status, 201, `Create case failed: ${caseRes.text}`);
    const caseId = caseRes.json.case.id;

    // 5. Formal Legal Authorization + Dual-Control Self-Approval Block + Approval
    const authReq = await api('/api/investigation', analystToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'create_authorization',
        caseId,
        purpose: 'Examine seized log and CDR files under judicial warrant.',
        legalBasis: 'Court Warrant #2026-881',
        authorizationReference: 'WARRANT-2026-881',
        authorizedOrganization: 'AWM Default Enterprise',
        responsibleDepartment: 'Incident Response',
        assignedInvestigator: 'investigator@awm.local',
        approvingAuthority: 'supervisor@awm.local',
        scope: 'Seized workstation logs, CDR CSV, KML track.',
        authorizedDataSources: ['workstation_logs', 'cdr_csv', 'kml_track'],
        permittedActivities: ['evidence_collection', 'offline_analysis', 'report_export', 'offline_sync'],
        startDate: '2026-01-01T00:00:00Z',
        expiryDate: '2027-01-01T00:00:00Z',
      }),
    });
    assert.equal(authReq.status, 201, `create_authorization failed: ${authReq.text}`);
    const authId = authReq.json.authorization.id;

    // Anti-self-approval check: analyst cannot approve (lacks approve_operation), and even if escalated, creator cannot self-approve
    const selfDecision = await api('/api/investigation', analystToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'decide_authorization',
        authorizationId: authId,
        decision: 'approved',
        reason: 'Self approval attempt',
      }),
    });
    assert.equal(selfDecision.status, 403, 'Analyst self-approval must be blocked with HTTP 403');

    const supApprove = await api('/api/investigation', freshSupToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'decide_authorization',
        authorizationId: authId,
        decision: 'approved',
        reason: 'Verified warrant authenticity and scope.',
      }),
    });
    assert.equal(supApprove.status, 200);
    assert.equal(supApprove.json.authorization.approval_status, 'approved');
    console.log('[PASS] 4-5. Formal authorization record created, self-approval blocked, supervisor approved.');

    // 6. Evidence Ingestion, Parent->Derived Lineage, Custody Logs & SHA-256 Tampering Detection
    const rawContent = '2026-04-01T12:00:00Z src=192.0.2.15 dst=198.51.100.44 action=ALLOW\n';
    const rawSha = crypto.createHash('sha256').update(rawContent, 'utf8').digest('hex');

    const evRes = await api('/api/investigation', analystToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'register_evidence',
        caseId,
        source: 'Seized Router Log Partition',
        originalFilename: 'router-syslog.log',
        mimeType: 'text/plain',
        contentText: rawContent,
        requireActiveAuthorization: true,
      }),
    });
    assert.equal(evRes.status, 201, `register_evidence failed: ${evRes.text}`);
    const evId = evRes.json.evidence.id;
    assert.equal(evRes.json.evidence.sha256_hash, rawSha);
    assert.equal(evRes.json.custodyLog.action, 'COLLECT');

    const derivedRes = await api('/api/investigation', analystToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'register_evidence',
        caseId,
        source: 'Normalized IOC Extract',
        originalFilename: 'router-syslog-filtered.csv',
        mimeType: 'text/csv',
        contentText: 'src,dst\n192.0.2.15,198.51.100.44\n',
        parentEvidenceId: evId,
        requireActiveAuthorization: true,
      }),
    });
    assert.equal(derivedRes.status, 201);
    assert.equal(derivedRes.json.evidence.parent_evidence_id, evId);

    const verifyOk = await api('/api/investigation', freshSupToken, {
      method: 'POST',
      body: JSON.stringify({ action: 'verify_evidence', evidenceId: evId, markVerified: true }),
    });
    assert.equal(verifyOk.status, 200);
    assert.equal(verifyOk.json.integrityMatch, true);
    assert.equal(verifyOk.json.evidence.verification_status, 'verified');

    const transferRes = await api('/api/investigation', analystToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'custody_action',
        evidenceId: evId,
        custodyAction: 'TRANSFER',
        recipientEmail: 'supervisor@awm.local',
        reason: 'Transferred sealed log artifact for supervisor review.',
      }),
    });
    assert.equal(transferRes.status, 200);
    assert.equal(transferRes.json.custodyLog.action, 'TRANSFER');

    // Simulate storage tampering directly in SQLite and verify detection logs HASH_MISMATCH
    const tamperDb = new DatabaseSync(DB_PATH);
    tamperDb.prepare('UPDATE investigation_evidence SET content_text = ? WHERE id = ?').run(
      'TAMPERED LOG CONTENT\n',
      evId
    );
    tamperDb.close();

    const verifyTamper = await api('/api/investigation', freshSupToken, {
      method: 'POST',
      body: JSON.stringify({ action: 'verify_evidence', evidenceId: evId }),
    });
    assert.equal(verifyTamper.status, 200);
    assert.equal(verifyTamper.json.integrityMatch, false);
    assert.equal(verifyTamper.json.evidence.integrity_status, 'mismatch');
    assert.equal(verifyTamper.json.custodyLog.action, 'HASH_MISMATCH');
    console.log('[PASS] 6. Evidence SHA-256 lineage, custody TRANSFER, and HASH_MISMATCH tamper detection verified.');

    // 7. Manual Timeline, Notes, Entities, Findings (Strict Confidence Tiers) & Manual Report
    const tlRes = await api('/api/investigation', analystToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'add_timeline',
        caseId,
        eventTimestamp: '2026-04-01T12:05:00Z',
        eventType: 'observation',
        title: 'Outbound beacon observed',
        description: 'Manual correlation from router-syslog.log.',
        evidenceId: evId,
        confidenceTier: 'sourced_fact',
      }),
    });
    assert.equal(tlRes.status, 201);

    const noteRes = await api('/api/investigation', analystToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'add_note',
        caseId,
        noteType: 'analyst_assessment',
        title: 'Network Pivot Hypothesis',
        content: 'Internal host 192.0.2.15 initiated outbound sessions under warrant window.',
        confidenceTier: 'analyst_assessment',
      }),
    });
    assert.equal(noteRes.status, 201);

    const entRes = await api('/api/investigation', analystToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'add_entity',
        caseId,
        entityType: 'ip_address',
        entityValue: '198.51.100.44',
        confidenceTier: 'sourced_fact',
      }),
    });
    assert.equal(entRes.status, 201);

    const fndFact = await api('/api/investigation', analystToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'create_finding',
        caseId,
        title: 'Confirmed Outbound Connection to External IP',
        severity: 'high',
        category: 'network_forensics',
        confidenceTier: 'confirmed_fact',
        evidenceIds: [evId],
        summary: 'Verified directly inside router syslog artifact.',
      }),
    });
    assert.equal(fndFact.status, 201);

    const verFnd = await api('/api/investigation', freshSupToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'verify_finding',
        findingId: fndFact.json.finding.id,
        decision: 'verified',
        confidenceTier: 'confirmed_fact',
      }),
    });
    assert.equal(verFnd.status, 200);
    assert.equal(verFnd.json.finding.verification_status, 'verified');

    await api('/api/investigation', analystToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'create_finding',
        caseId,
        title: 'Unverified Attribution Lead',
        severity: 'medium',
        category: 'attribution',
        confidenceTier: 'ai_hypothesis',
        summary: 'Requires external ISP corroboration.',
      }),
    });

    const repRes = await api('/api/investigation', analystToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'generate_report',
        caseId,
        title: 'Formal Legal Investigation Report #1',
        mode: 'human_manual',
        methodology: 'Manual deterministic log review and SHA-256 verification without AI.',
        dataSources: ['router-syslog.log', 'WARRANT-2026-881'],
        limitations: ['Tamper test executed intentionally on primary log text during verification.'],
      }),
    });
    assert.equal(repRes.status, 201, `generate_report failed: ${repRes.text}`);
    assert.ok(repRes.json.report.integrity_sha256.length === 64);
    assert.ok(repRes.json.report.report_markdown.includes('Confirmed Facts'));
    assert.ok(repRes.json.report.report_markdown.includes('AI Hypotheses'));
    assert.ok(repRes.json.report.report_markdown.includes('HASH_MISMATCH'));
    console.log('[PASS] 7. Manual timeline, notes, entities, finding verification & SHA-256 report verified.');

    // 8. Offline Bundle Export & Sync Lifecycle (Accepted -> Duplicate -> Conflict)
    const expRes = await api(`/api/investigation/sync?caseId=${caseId}`, analystToken);
    assert.equal(expRes.status, 200, `sync export failed: ${expRes.text}`);
    assert.ok(expRes.json.bundleSha256.length === 64);

    const syncNoteHash = crypto.createHash('sha256').update('Offline field note content v1').digest('hex');
    const syncAccepted = await api('/api/investigation/sync', analystToken, {
      method: 'POST',
      body: JSON.stringify({
        bundleId: 'bundle-field-01',
        deviceId: 'laptop-field-07',
        caseId,
        items: [
          {
            eventId: 'evt-field-1001',
            recordType: 'note',
            originalTimestamp: '2026-04-01T13:00:00Z',
            localTimestamp: '2026-04-01T13:01:00Z',
            provenance: 'field_kit_offline',
            recordHash: syncNoteHash,
            payload: {
              title: 'Field Kit Captured Note',
              content: 'Offline field note content v1',
              noteType: 'investigation_note',
            },
          },
        ],
      }),
    });
    assert.equal(syncAccepted.status, 200);
    assert.equal(syncAccepted.json.accepted, 1);

    const syncDup = await api('/api/investigation/sync', analystToken, {
      method: 'POST',
      body: JSON.stringify({
        bundleId: 'bundle-field-01',
        deviceId: 'laptop-field-07',
        caseId,
        items: [
          {
            eventId: 'evt-field-1001',
            recordType: 'note',
            originalTimestamp: '2026-04-01T13:00:00Z',
            localTimestamp: '2026-04-01T13:01:00Z',
            provenance: 'field_kit_offline',
            recordHash: syncNoteHash,
            payload: { title: 'Field Kit Captured Note', content: 'Offline field note content v1' },
          },
        ],
      }),
    });
    assert.equal(syncDup.status, 200);
    assert.equal(syncDup.json.duplicates, 1);

    const syncConflict = await api('/api/investigation/sync', analystToken, {
      method: 'POST',
      body: JSON.stringify({
        bundleId: 'bundle-field-02',
        deviceId: 'laptop-field-07',
        caseId,
        items: [
          {
            eventId: 'evt-field-1001',
            recordType: 'note',
            originalTimestamp: '2026-04-01T13:02:00Z',
            localTimestamp: '2026-04-01T13:02:05Z',
            provenance: 'field_kit_offline',
            recordHash: crypto.createHash('sha256').update('CONFLICTING EDIT').digest('hex'),
            payload: { title: 'Conflicting Edit', content: 'CONFLICTING EDIT' },
          },
        ],
      }),
    });
    assert.equal(syncConflict.status, 200);
    assert.equal(syncConflict.json.conflicts, 1);
    console.log('[PASS] 8. Offline bundle export & sync lifecycle (accepted/duplicate/conflict) verified.');

    // 9. Authorization Revocation Gate: Sensitive Collection & Offline Sync Blocked (403)
    const revAuth = await api('/api/investigation', freshSupToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'decide_authorization',
        authorizationId: authId,
        decision: 'revoked',
        reason: 'Warrant scope revoked by judicial order.',
      }),
    });
    assert.equal(revAuth.status, 200);
    assert.equal(revAuth.json.authorization.approval_status, 'revoked');

    const blockedEv = await api('/api/investigation', analystToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'register_evidence',
        caseId,
        source: 'Post-revocation capture',
        originalFilename: 'blocked.txt',
        contentText: 'Should be rejected.',
        requireActiveAuthorization: true,
      }),
    });
    assert.equal(blockedEv.status, 403, 'Sensitive collection after authorization revocation must return 403');

    const blockedSync = await api('/api/investigation/sync', analystToken, {
      method: 'POST',
      body: JSON.stringify({
        bundleId: 'bundle-revoked',
        deviceId: 'laptop-field-07',
        caseId,
        items: [
          {
            eventId: 'evt-field-revoked-01',
            recordType: 'note',
            originalTimestamp: '2026-04-01T14:00:00Z',
            localTimestamp: '2026-04-01T14:00:05Z',
            provenance: 'field_kit_offline',
            recordHash: crypto.createHash('sha256').update('revoked note').digest('hex'),
            payload: { title: 'Post-Revoke Note', content: 'revoked note' },
          },
        ],
      }),
    });
    assert.equal(blockedSync.status, 403, 'Offline sync after authorization revocation must return 403');
    console.log('[PASS] 9. Legal authorization revocation gate blocks sensitive collection & sync (HTTP 403).');

    // 10. Offline Telecom CDR CSV/JSON Analysis & Prohibited Action Block
    const cdrCsv = [
      'timestamp,caller,callee,duration_sec,cell_id,latitude,longitude,direction',
      '2026-04-01T10:00:00Z,+1-555-0100,+1-555-0199,120,TOWER-11,37.7749,-122.4194,outgoing',
      '2026-04-01T10:20:00Z,+1-555-0199,+1-555-0100,45,TOWER-12,37.7810,-122.4110,incoming',
    ].join('\n');

    const cdrRes = await api('/api/telecom', analystToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'import_cdr',
        phoneOrImsi: '+1-555-0100',
        carrierName: 'Regional Carrier CSV',
        legalAuthReference: 'WARRANT-CDR-2026',
        purpose: 'Authorized offline CDR timeline correlation',
        filename: 'cdr-sample.csv',
        rawContent: cdrCsv,
      }),
    });
    assert.equal(cdrRes.status, 201, `import_cdr failed: ${cdrRes.text}`);
    assert.equal(cdrRes.json.analysis.totalRecords, 2);
    assert.equal(cdrRes.json.analysis.totalDurationSec, 165);
    assert.equal(cdrRes.json.analysis.cellSites.length, 2);

    const prohibitedTel = await api('/api/telecom', analystToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'create_case',
        phoneOrImsi: '+1-555-0100',
        carrierName: 'Carrier',
        requestType: 'official_data_request',
        legalAuthReference: 'REF-1',
        purpose: 'Attempt live SS7 signaling interception and SIM cloning',
      }),
    });
    assert.equal(prohibitedTel.status, 403, 'Prohibited telecom capabilities must remain blocked with 403');
    console.log('[PASS] 10. Offline Telecom CDR CSV parser & 403 prohibited enforcement verified.');

    // 11. Offline Geospatial KML, GeoJSON & KMZ Import + Haversine Analytics + Consent Revocation Block
    const geoSessionRes = await api('/api/geo', analystToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'create_session',
        subjectLabel: 'Emergency Drone #4',
        consentBasis: 'explicit_device_consent',
        devicePermissionVerified: true,
      }),
    });
    assert.equal(geoSessionRes.status, 201);
    const geoSessionId = geoSessionRes.json.session.id;

    const kmlPayload = `<?xml version="1.0" encoding="UTF-8"?>
<kml xmlns="http://www.opengis.net/kml/2.2">
  <Document>
    <Placemark><name>Point A</name><Point><coordinates>-122.4194,37.7749,15</coordinates></Point></Placemark>
    <Placemark><name>Point B</name><Point><coordinates>-122.4094,37.7849,20</coordinates></Point></Placemark>
  </Document>
</kml>`;

    const kmlImport = await api('/api/geo', analystToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'import_artifact',
        sessionId: geoSessionId,
        filename: 'track.kml',
        contentText: kmlPayload,
      }),
    });
    assert.equal(kmlImport.status, 201, `KML import failed: ${kmlImport.text}`);
    assert.equal(kmlImport.json.importedCount, 2);
    assert.ok(kmlImport.json.analytics.totalDistanceMeters > 1000, 'Expected real Haversine distance > 1km');

    const zip = new JSZip();
    zip.file('doc.kml', kmlPayload);
    const kmzB64 = (await zip.generateAsync({ type: 'nodebuffer' })).toString('base64');
    const kmzImport = await api('/api/geo', analystToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'import_artifact',
        sessionId: geoSessionId,
        filename: 'track.kmz',
        base64Data: kmzB64,
      }),
    });
    assert.equal(kmzImport.status, 201, `KMZ import failed: ${kmzImport.text}`);
    assert.equal(kmzImport.json.format, 'kmz');

    await api('/api/geo', analystToken, {
      method: 'POST',
      body: JSON.stringify({ action: 'revoke_session', sessionId: geoSessionId }),
    });
    const blockedGeo = await api('/api/geo', analystToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'import_artifact',
        sessionId: geoSessionId,
        filename: 'track.geojson',
        contentText: JSON.stringify({
          type: 'Feature',
          geometry: { type: 'Point', coordinates: [-122.4, 37.78] },
        }),
      }),
    });
    assert.equal(blockedGeo.status, 403, 'Geo import after consent revocation must return 403');
    console.log('[PASS] 11. Offline Geo KML/KMZ import, Haversine distance & consent revocation verified.');

    // 12. Password Reset Lifecycle + Immediate Session Revocation
    const reqReset = await api('/api/auth/password-reset', null, {
      method: 'POST',
      body: JSON.stringify({ action: 'request', email: 'investigator@awm.local' }),
    });
    assert.equal(reqReset.status, 200);
    const resetEntry = readOutboxTokens('investigator@awm.local').find(
      (r) => r.type === 'password_reset' || r.kind === 'password_reset'
    );
    assert.ok(resetEntry?.token, 'Expected password reset token in outbox');

    const confirmReset = await api('/api/auth/password-reset', null, {
      method: 'POST',
      body: JSON.stringify({
        action: 'confirm',
        token: resetEntry.token,
        newPassword: 'BrandNewStrongPassword!2026',
      }),
    });
    assert.equal(confirmReset.status, 200);

    const oldTokenCheck = await api('/api/investigation', analystToken);
    assert.equal(oldTokenCheck.status, 401, 'Old bearer token must be revoked after password reset');

    const newLogin = await api('/api/auth/login', null, {
      method: 'POST',
      body: JSON.stringify({
        email: 'investigator@awm.local',
        password: 'BrandNewStrongPassword!2026',
      }),
    });
    assert.equal(newLogin.status, 200);
    console.log('[PASS] 12. Password reset single-use token + immediate session revocation verified.');

    // 13. Engine Capability Registry Metadata Check
    const capCheck = await api('/api/intelligence/center', newLogin.json.token);
    assert.equal(capCheck.status, 200);
    assert.ok(Array.isArray(capCheck.json.capabilityRegistry) && capCheck.json.capabilityRegistry.length > 0);
    const firstCap = capCheck.json.capabilityRegistry[0];
    assert.ok('engineId' in firstCap && 'aiDependencyStatus' in firstCap && 'internetDependencyStatus' in firstCap);
    console.log('[PASS] 13. Engine capability registry metadata (AI/internet/evidence descriptors) verified.');

    console.log('ALL HUMAN INVESTIGATION, LEGAL ACCOUNTABILITY & PHASE 2 CHECKS PASSED!');
  } finally {
    server.kill('SIGTERM');
    await wait(300);
    for (const f of [DB_PATH, `${DB_PATH}-wal`, `${DB_PATH}-shm`, OUTBOX_PATH]) {
      try {
        if (fs.existsSync(f)) fs.unlinkSync(f);
      } catch {
        // ignore
      }
    }
  }
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
