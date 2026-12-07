import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import JSZip from 'jszip';

const PORT = 3013;
const BASE_URL = `http://127.0.0.1:${PORT}`;
const RUN_ID = Date.now();
const DB_PATH = `/tmp/awm-sse-verify-${RUN_ID}.db`;

function wait(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function api(route, token = null, opts = {}) {
  const headers = { ...(opts.headers || {}) };
  if (!(opts.body instanceof FormData) && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(`${BASE_URL}${route}`, { ...opts, headers });
  const text = await res.text();
  let json = {};
  try {
    json = JSON.parse(text);
  } catch {
    json = { raw: text };
  }
  return { status: res.status, json, text, res };
}

async function run() {
  console.log('=== AWM Software Security Engineering Comprehensive Verification ===');
  const standaloneServer = path.resolve('.next/standalone/server.js');
  assert.ok(fs.existsSync(standaloneServer), 'Standalone server missing — run build first.');

  const server = spawn('node', [standaloneServer], {
    env: {
      ...process.env,
      PORT: String(PORT),
      HOSTNAME: '127.0.0.1',
      AWM_DB_PATH: DB_PATH,
      AWM_PROJECT_ROOT: process.cwd(),
      AWM_SECRET_KEY: 'awm-sse-verify-secret-key-for-32-bytes!',
      AWM_SECRET_KEY_VERSION: '1',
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
    assert.ok(healthy, `Server failed health check on port ${PORT}. Logs:\n${logs}`);

    // 1. Setup Admin + Create Second Tenant User
    const setupRes = await api('/api/auth/setup', null, {
      method: 'POST',
      body: JSON.stringify({
        name: 'Eng. Abdulkadir Mohamud',
        email: 'admin@awm.local',
        password: 'SuperSecurePassword!2026',
        confirmPassword: 'SuperSecurePassword!2026',
      }),
    });
    assert.equal(setupRes.status, 200, `Setup failed: ${setupRes.text}`);
    const adminToken = setupRes.json.token;

    const orgBRes = await api('/api/tenants', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'create_organization',
        name: 'Beta Isolated Org',
        category: 'enterprise',
        deploymentMode: 'private_cloud',
      }),
    });
    assert.equal(orgBRes.status, 201, `Create org B failed: ${orgBRes.text}`);
    const orgBId = orgBRes.json.organization.id;

    const verifyOrgB = await api('/api/tenants', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'verify_organization',
        organizationId: orgBId,
        decision: 'verified',
      }),
    });
    assert.equal(verifyOrgB.status, 200);

    const userBRes = await api('/api/admin/users', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        name: 'Tenant B Analyst',
        email: 'analyst@betacorp.local',
        password: 'BetaCorpSecurePassword!2026',
        role: 'analyst',
        accountCategory: 'enterprise',
        organizationId: orgBId,
        granularRole: 'enterprise_analyst',
      }),
    });
    assert.ok(userBRes.status === 200 || userBRes.status === 201, `Create Tenant B user failed: ${userBRes.text}`);

    const loginB = await api('/api/auth/login', null, {
      method: 'POST',
      body: JSON.stringify({ email: 'analyst@betacorp.local', password: 'BetaCorpSecurePassword!2026' }),
    });
    assert.equal(loginB.status, 200);
    const tenantBToken = loginB.json.token;
    console.log('[PASS] 1. Auth & multi-tenant actors initialized.');

    // 2. Security Tests on Ingestion: Reject ZIP Slip traversal + SSRF git URL
    const evilZip = new JSZip();
    evilZip.file('../../etc/passwd', 'root:x:0:0:root:/root:/bin/bash');
    const evilBuf = await evilZip.generateAsync({ type: 'nodebuffer' });
    const slipRes = await api('/api/sse', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'create_project',
        name: 'Evil Traversal Test',
        sourceType: 'zip',
        zipBase64: evilBuf.toString('base64'),
      }),
    });
    assert.equal(slipRes.status, 400, `Expected ZIP Slip rejection (400), got ${slipRes.status}: ${slipRes.text}`);

    const ssrfGitRes = await api('/api/sse', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'create_project',
        name: 'SSRF Metadata Repo',
        sourceType: 'git',
        repoUrl: 'https://169.254.169.254/latest/meta-data.git',
        ownerConfirmedAuth: true,
      }),
    });
    assert.equal(ssrfGitRes.status, 400, `Expected SSRF git rejection, got ${ssrfGitRes.status}`);
    console.log('[PASS] 2. ZIP Slip traversal & Git SSRF metadata URL strictly rejected.');

    // 3. Valid Multi-Stack ZIP Upload (Node/Express/React/SQL/Dockerfile) via Multipart FormData
    const appZip = new JSZip();
    appZip.file(
      'app-repo/package.json',
      JSON.stringify(
        {
          name: 'demo-fullstack-app',
          version: '1.0.0',
          dependencies: { express: '4.18.2', react: '18.2.0', lodash: '4.17.15', pg: '8.11.0' },
        },
        null,
        2
      )
    );
    appZip.file(
      'app-repo/src/routes/users.js',
      `import express from 'express';
const router = express.Router();
router.get('/users', async (req, res) => {
  const userId = req.query.id;
  const sql = \`SELECT id, email FROM users WHERE id = \${userId}\`;
  res.cookie('awm_session', 'demo', { httpOnly: false });
  return res.json({ sql });
});
export function parseData(raw) {
  try {
    return JSON.parse(raw);
  } catch (e) {}
}
`
    );
    appZip.file(
      'app-repo/src/db/schema.sql',
      `CREATE TABLE users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL,
  password TEXT NOT NULL
);
DELETE FROM audit_temp;
`
    );
    appZip.file(
      'app-repo/Dockerfile',
      `FROM node:latest
ENV API_TOKEN=hardcoded_docker_token_1234567890
EXPOSE 22
CMD ["node", "src/routes/users.js"]
`
    );
    appZip.file('app-repo/.env.example', 'DEBUG=true\n');

    const validZipBuf = await appZip.generateAsync({ type: 'nodebuffer' });
    const form = new FormData();
    form.append('file', new File([new Uint8Array(validZipBuf)], 'demo-fullstack.zip', { type: 'application/zip' }));
    form.append('name', 'Demo Full-Stack Enterprise App');
    form.append('description', 'Multipart ZIP full-stack security engineering test');
    form.append('operatingMode', 'hybrid_ai_native');

    const uploadRes = await api('/api/sse', adminToken, { method: 'POST', body: form });
    assert.equal(uploadRes.status, 201, `ZIP upload failed: ${uploadRes.text}`);
    const projectId = uploadRes.json.project.id;
    const origVersionId = uploadRes.json.project.original_version_id;
    const activeVersionId = uploadRes.json.project.active_version_id;
    assert.ok(origVersionId && activeVersionId && origVersionId !== activeVersionId, 'Expected v1 immutable + v2 working');
    console.log(`[PASS] 3. Multipart ZIP ingested cleanly (${projectId}, original v1 + working v2).`);

    // 4. Verify Technology Discovery & Tenant Isolation
    const wsRes = await api(`/api/sse?projectId=${projectId}`, adminToken);
    assert.equal(wsRes.status, 200);
    assert.ok(
      wsRes.json.technologies.some((t) => t.name.includes('Express')) &&
        wsRes.json.technologies.some((t) => t.name === 'React') &&
        wsRes.json.technologies.some((t) => t.name === 'Docker'),
      'Expected Express, React, Docker detected automatically'
    );

    const crossTenantRes = await api(`/api/sse?projectId=${projectId}`, tenantBToken);
    assert.equal(crossTenantRes.status, 403, `Expected cross-tenant 403, got ${crossTenantRes.status}`);
    const tenantBProjectRes = await api('/api/sse', tenantBToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'create_project',
        name: 'Beta Private Snapshot',
        sourceType: 'files',
        files: [{ path: 'private.txt', content: 'TENANT_B_PRIVATE_SNAPSHOT_CANARY' }],
        ownerConfirmedAuth: true,
      }),
    });
    assert.equal(tenantBProjectRes.status, 201, tenantBProjectRes.text);
    const tenantBProjectId = tenantBProjectRes.json.project.id;
    const reportIsolationCanary = 'TENANT_A_REPORT_ISOLATION_CANARY';
    const reportAsset = await api('/api/assets', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        name: reportIsolationCanary,
        type: 'repo',
        target_value: 'https://tenant-a-report.invalid/repository',
        environment: 'local_fixture',
        authorized_scope_patterns: 'tenant-a-report.invalid',
        owner: 'SSE isolation acceptance test',
      }),
    });
    assert.equal(reportAsset.status, 200, reportAsset.text);
    const tenantAReport = await api('/api/reports?format=json', adminToken);
    const tenantBReport = await api('/api/reports?format=json', tenantBToken);
    assert.equal(tenantAReport.status, 200);
    assert.equal(tenantBReport.status, 200, tenantBReport.text);
    assert.match(tenantAReport.res.headers.get('cache-control') || '', /no-store/i);
    assert.match(tenantBReport.res.headers.get('cache-control') || '', /no-store/i);
    assert.ok(tenantAReport.text.includes(reportIsolationCanary));
    assert.equal(tenantBReport.text.includes(reportIsolationCanary), false, 'Unified report leaked a Tenant A asset into Tenant B.');
    const crossProjectVersionJson = await api(
      `/api/sse/${tenantBProjectId}?versionId=${activeVersionId}`,
      tenantBToken
    );
    assert.equal(crossProjectVersionJson.status, 404);
    assert.match(crossProjectVersionJson.res.headers.get('cache-control') || '', /no-store/i);
    assert.equal(crossProjectVersionJson.text.includes('hardcoded_docker_token_1234567890'), false);
    const crossProjectVersionZip = await api(
      `/api/sse/${tenantBProjectId}?download=zip&versionId=${activeVersionId}`,
      tenantBToken
    );
    assert.equal(crossProjectVersionZip.status, 404);
    assert.match(crossProjectVersionZip.res.headers.get('cache-control') || '', /no-store/i);
    console.log('[PASS] 4. Tech stack discovery & cross-tenant 403 isolation verified.');

    // 5. Run Full-Stack Assessment (Offline AI = UNAVAILABLE, Native + Bug + DB + Config + SCA + Container = REAL FINDINGS)
    const assessRes = await api('/api/sse', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'run_assessment',
        projectId,
        operatingMode: 'hybrid_ai_native',
        aiEnabled: true,
      }),
    });
    assert.equal(assessRes.status, 201, `Assessment failed: ${assessRes.text}`);
    assert.equal(assessRes.json.aiStatus, 'unavailable', 'Must honestly report AI unavailable when GEMINI_API_KEY empty');
    assert.ok(assessRes.json.findingsCount >= 6, `Expected >= 6 native findings, got ${assessRes.json.findingsCount}`);

    const postAssess = await api(`/api/sse?projectId=${projectId}`, adminToken);
    assert.equal(postAssess.json.agentExecutions.length, 14, 'All 14 AI agents must record status honestly');
    assert.ok(
      postAssess.json.agentExecutions.every((a) => a.status === 'unavailable'),
      'All 14 AI agents should be unavailable cleanly without hallucinated output'
    );
    const cookieFinding = postAssess.json.findings.find((f) => f.title.toLowerCase().includes('httponly'));
    assert.ok(cookieFinding, 'Expected httpOnly: false finding detected by native Config & Headers analyzer');
    console.log(`[PASS] 5. Hybrid assessment found ${assessRes.json.findingsCount} real findings and tracked 14 AI agents honestly.`);

    // 6. Propose Remediation -> RBAC check on Tenant B / Analyst -> Human Approve & Apply to Isolated Copy
    const remRes = await api('/api/sse', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'propose_remediation',
        findingId: cookieFinding.id,
        preferAi: false,
      }),
    });
    assert.equal(remRes.status, 201, `Propose remediation failed: ${remRes.text}`);
    const remediationId = remRes.json.remediation.id;
    assert.ok(remRes.json.remediation.unified_diff.includes('httpOnly: true'), 'Expected unified diff fixing httpOnly');

    const applyRes = await api('/api/sse', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'decide_remediation',
        remediationId,
        decision: 'approve_and_apply',
      }),
    });
    assert.equal(applyRes.status, 200, `Apply remediation failed: ${applyRes.text}`);
    const patchedVersionId = applyRes.json.newVersion.id;
    assert.notEqual(patchedVersionId, origVersionId, 'Patch must create new snapshot and NEVER mutate v1 original');

    // Diff v1 immutable vs v3 patched
    const diffRes = await api('/api/sse', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'diff_versions',
        projectId,
        baseVersionId: origVersionId,
        targetVersionId: patchedVersionId,
      }),
    });
    assert.equal(diffRes.status, 200);
    assert.equal(diffRes.json.changedFilesCount, 1);
    assert.ok(diffRes.json.fileDiffs[0].unifiedDiff.includes('httpOnly: true'));
    console.log('[PASS] 6. Remediation proposed, approved, applied to working snapshot v3, original v1 immutable, diff verified.');

    // 7. Isolated Verification Retest -> Evidence-Backed Promotion to VERIFIED
    const testRes = await api('/api/sse', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'run_tests',
        projectId,
        versionId: patchedVersionId,
        remediationId,
        findingId: cookieFinding.id,
        testTypes: ['syntax_validation', 'dependency_sanity', 'security_retest'],
      }),
    });
    assert.equal(testRes.status, 201, `Isolated test run failed: ${testRes.text}`);
    assert.equal(testRes.json.testRun.overall_status, 'PASS', `Expected PASS after fix, got ${testRes.json.testRun.overall_status}`);

    const afterVerify = await api(`/api/sse?projectId=${projectId}`, adminToken);
    const verifiedFinding = afterVerify.json.findings.find((f) => f.id === cookieFinding.id);
    assert.equal(verifiedFinding.lifecycle_status, 'VERIFIED', 'Finding should transition to VERIFIED after passing isolated retest');
    console.log('[PASS] 7. Isolated sandbox verification PASS promoted finding to VERIFIED.');

    // 8. Rollback + Report + ZIP Export + Cross-Division Handoff
    const rbRes = await api('/api/sse', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'rollback_version',
        projectId,
        targetVersionId: origVersionId,
        reason: 'Verification of rollback integrity',
      }),
    });
    assert.equal(rbRes.status, 200, `Rollback failed: ${rbRes.text}`);
    assert.equal(rbRes.json.version.version_kind, 'rollback_snapshot');

    const rptRes = await api('/api/sse', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'generate_report',
        projectId,
        reportType: 'technical',
      }),
    });
    assert.equal(rptRes.status, 201);
    assert.ok(rptRes.json.report.integrity_sha256.length === 64);

    const handoffRes = await api('/api/sse', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'handoff_finding',
        findingId: cookieFinding.id,
        target: 'soc_event',
      }),
    });
    assert.equal(handoffRes.status, 201);

    const exportZipRes = await fetch(`${BASE_URL}/api/sse/${projectId}?download=zip`, {
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    assert.equal(exportZipRes.status, 200);
    assert.ok((await exportZipRes.arrayBuffer()).byteLength > 200);
    console.log('[PASS] 8. Rollback, SHA-256 Technical Report, SOC Handoff, and Snapshot ZIP Export verified.');

    console.log('\nALL SOFTWARE SECURITY ENGINEERING CHECKS PASSED.');
  } finally {
    server.kill('SIGTERM');
    await wait(300);
    try {
      fs.unlinkSync(DB_PATH);
    } catch {
      // ignore
    }
  }
}

run().catch((err) => {
  console.error('\nSOFTWARE SECURITY ENGINEERING VERIFICATION FAILED:', err);
  process.exit(1);
});
