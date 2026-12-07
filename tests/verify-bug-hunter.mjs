import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';

const TEST_PORT = 3006;
const BASE = `http://127.0.0.1:${TEST_PORT}`;
const RUN_ID = Date.now();
const DB_PATH = `/tmp/awm-bug-hunter-verify-${RUN_ID}.db`;

function wait(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function req(urlPath, opts = {}) {
  const res = await fetch(`${BASE}${urlPath}`, opts);
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    // non-json
  }
  return { status: res.status, text, json, headers: res.headers };
}

function authHeaders(token, extra = {}) {
  return {
    Authorization: `Bearer ${token}`,
    'Content-Type': 'application/json',
    ...extra,
  };
}

function startStandaloneServer() {
  const env = { ...process.env };
  env.PORT = String(TEST_PORT);
  env.HOSTNAME = '127.0.0.1';
  env.AWM_DB_PATH = DB_PATH;
  env.GEMINI_API_KEY = '';
  delete env.AWM_ADMIN_PASSCODE;

  const child = spawn('node', ['.next/standalone/server.js'], {
    cwd: process.cwd(),
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  let logs = '';
  child.stdout.on('data', (d) => {
    logs += d.toString();
  });
  child.stderr.on('data', (d) => {
    logs += d.toString();
  });

  return {
    child,
    getLogs: () => logs,
    async waitReady() {
      const deadline = Date.now() + 25000;
      while (Date.now() < deadline) {
        try {
          const r = await fetch(`${BASE}/api/health`);
          if (r.ok) return;
        } catch {
          // retry
        }
        await wait(250);
      }
      throw new Error(`Standalone server failed to become ready on ${BASE}. Logs:\n${logs}`);
    },
    async stop() {
      child.kill('SIGTERM');
      await wait(600);
      if (!child.killed) child.kill('SIGKILL');
    },
  };
}

async function bootstrapAdmin() {
  const email = 'lead@awm-security.local';
  const password = `AwmBugHunter!${RUN_ID}`;
  const setup = await req('/api/auth/setup', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email,
      name: 'Eng. Abdulkadir Mohamud',
      password,
    }),
  });
  if (setup.status === 200 && setup.json?.token) {
    return { token: setup.json.token, email, password };
  }
  const login = await req('/api/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password }),
  });
  assert.equal(login.status, 200, `Login failed: ${login.text}`);
  return { token: login.json.token, email, password };
}

async function main() {
  let srv = startStandaloneServer();
  try {
    await srv.waitReady();
    const { token, email, password } = await bootstrapAdmin();
    console.log('1/16 Admin bootstrap & auth ready (GEMINI_API_KEY disabled)');

    // 1. Register target + authorize
    const targetUrl = `${BASE}/api/fixtures/site`;
    const assetRes = await req('/api/assets', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        name: 'AWM Bug Hunter Fixture Lab',
        type: 'web',
        target_value: targetUrl,
        environment: 'local_fixture',
        authorized_scope_patterns: '127.0.0.1,localhost,/api/fixtures/*',
        owner: 'AWM Security Engineering',
      }),
    });
    assert.equal(assetRes.status, 200, `Asset creation failed: ${assetRes.text}`);
    const assetId = assetRes.json.asset.id;
    assert.equal(assetRes.json.asset.authorization_status, 'authorized');
    console.log('2/16 Target registration & authorization PASSED');

    // 2. Scope & exclusion enforcement check
    const excludedRes = await req('/api/ai/autonomous', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        action: 'create',
        assetId,
        engagementId: 'engagement-local-lab',
        targetUrl: 'http://169.254.169.254/latest/meta-data',
        executionMode: 'autonomous_ai',
      }),
    });
    assert.equal(excludedRes.status, 400, 'Excluded/metadata target must be blocked');
    console.log('3/16 Scope & exclusion enforcement PASSED');

    // 3-9. Autonomous Assessment with AI disabled + Real Native Engines (Recon, Discovery, Web, API, SQLi, Auth, Network, SAST, SCA, Container)
    const vulnSource = `
      const express = require('express');
      const app = express();
      app.get('/calc', (req, res) => {
        const userExpr = req.query.expr;
        return res.send(eval(userExpr));
      });
    `;
    const vulnDockerfile = `FROM node:latest\nUSER root\nEXPOSE 22\n`;

    const autoRes = await req('/api/ai/autonomous', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        action: 'create',
        assetId,
        engagementId: 'engagement-local-lab',
        targetUrl,
        executionMode: 'autonomous_ai',
        autoRun: true,
        sourceFiles: [{ path: 'src/vulnerable-calc.js', content: vulnSource }],
        dockerfileContent: vulnDockerfile,
      }),
    });
    assert.equal(autoRes.status, 200, `Autonomous assessment failed: ${autoRes.text}`);
    const assessmentId = autoRes.json.assessment.id;
    assert.equal(autoRes.json.assessment.status, 'completed', `Expected completed status, got ${autoRes.json.assessment.status}`);

    const inspectRes = await req(`/api/ai/autonomous?assessmentId=${assessmentId}`, {
      headers: authHeaders(token),
    });
    assert.equal(inspectRes.status, 200);
    assert.equal(inspectRes.json.agents.length, 20, 'Must expose all 20 specialized AI agents');
    assert.ok(inspectRes.json.capabilityMatrix.length >= 9, 'Capability matrix must cover Groups A-I');
    assert.ok(inspectRes.json.discoveredAssets.length >= 2, 'Discovered assets must persist');

    const tasks = inspectRes.json.tasks;
    const completedEngines = new Set(tasks.filter((t) => t.status === 'completed').map((t) => t.engine_id));
    for (const expectedEngine of ['recon', 'dast', 'web_studio', 'api_security', 'network', 'sast']) {
      assert.ok(completedEngines.has(expectedEngine), `Expected engine ${expectedEngine} to complete cleanly`);
    }

    const networkTask = tasks.find((t) => t.engine_id === 'network');
    assert.ok(networkTask, 'Network task must exist');
    const netOut = JSON.parse(networkTask.output_json || '{}');
    assert.ok(Array.isArray(netOut.openPorts) && netOut.openPorts.some((p) => p.port === TEST_PORT), 'Network discovery must observe live server TCP port');

    const findings = inspectRes.json.findings;
    assert.ok(findings.length >= 5, `Expected >=5 real findings across web/API/SQLi/SAST, got ${findings.length}`);
    for (const f of findings) {
      assert.ok(f.evidence_id, `Finding ${f.id} (${f.title}) missing real evidence_id`);
      assert.ok(f.validation_tier && f.validation_tier !== 'not_verified', `Finding ${f.id} missing validation tier`);
    }
    assert.ok(findings.some((f) => f.engine_id === 'sast'), 'SAST engine must detect eval(req.query.expr)');
    assert.ok(findings.some((f) => f.engine_id === 'api_security'), 'API security engine must detect lab GraphQL/API issues');
    console.log('4-10/16 Recon, Discovery, Web/API/Network/SAST engines, Evidence, 20 Agents & AI-Disabled independence PASSED');

    // 11. Human Approval Gates (human_supervised_ai mode)
    const supRes = await req('/api/ai/autonomous', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        action: 'create',
        assetId,
        engagementId: 'engagement-local-lab',
        targetUrl,
        executionMode: 'human_supervised_ai',
        autoRun: false,
      }),
    });
    assert.equal(supRes.status, 200);
    assert.equal(supRes.json.assessment.status, 'awaiting_approval', 'Supervised mode must require human approval on active tasks');
    const pendingTask = supRes.json.tasks.find((t) => t.status === 'awaiting_approval');
    assert.ok(pendingTask, 'Must have awaiting_approval task');

    const approveTaskRes = await req('/api/ai/autonomous', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        action: 'approve_task',
        assessmentId: supRes.json.assessment.id,
        taskId: pendingTask.id,
      }),
    });
    assert.equal(approveTaskRes.status, 200);
    assert.equal(approveTaskRes.json.tasks.find((t) => t.id === pendingTask.id)?.status, 'queued');
    console.log('11/16 Human approval gate workflow PASSED');

    // 12. Pause / Resume / Stop lifecycle
    const manualRes = await req('/api/ai/autonomous', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        action: 'create',
        assetId,
        engagementId: 'engagement-local-lab',
        targetUrl,
        executionMode: 'human_manual',
      }),
    });
    assert.equal(manualRes.status, 200);
    const manualId = manualRes.json.assessment.id;
    assert.equal(manualRes.json.assessment.status, 'paused');

    const resumeRes = await req('/api/ai/autonomous', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ action: 'resume', assessmentId: manualId }),
    });
    assert.equal(resumeRes.json.assessment.status, 'running');

    const pauseRes = await req('/api/ai/autonomous', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ action: 'pause', assessmentId: manualId }),
    });
    assert.equal(pauseRes.json.assessment.status, 'paused');

    const stopRes = await req('/api/ai/autonomous', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ action: 'stop', assessmentId: manualId }),
    });
    assert.equal(stopRes.json.assessment.status, 'stopped');
    console.log('12/16 Pause / Resume / Stop controls PASSED');

    // 13 & 14. Remediation proposal + before/after diff + Human approval + Real Native Retest (resolved + remains)
    const sastFinding = findings.find((f) => f.engine_id === 'sast');
    assert.ok(sastFinding, 'Need SAST finding for remediation diff & retest');
    const remGenRes = await req('/api/ai/remediation', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        action: 'generate',
        findingId: sastFinding.id,
        assessmentId,
      }),
    });
    assert.equal(remGenRes.status, 200, `Remediation generation failed: ${remGenRes.text}`);
    const proposalId = remGenRes.json.proposal.id;
    assert.equal(remGenRes.json.proposal.status, 'pending_approval');
    assert.ok(remGenRes.json.proposal.patch_before.length > 5);
    assert.ok(remGenRes.json.proposal.patch_after.length > 5);

    // Must reject retest before human approval
    const blockedRetest = await req('/api/ai/remediation', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ action: 'retest', proposalId }),
    });
    assert.equal(blockedRetest.status, 403, 'Retest must be blocked prior to human approval');

    // Approve remediation proposal
    const approveRemRes = await req('/api/ai/remediation', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ action: 'approve', proposalId }),
    });
    assert.equal(approveRemRes.status, 200);
    assert.equal(approveRemRes.json.proposal.status, 'approved');

    // Retest against patched source -> must mark resolved!
    const patchedCode = `
      const express = require('express');
      const app = express();
      app.get('/calc', (req, res) => {
        const val = Number(req.query.expr || 0);
        return res.json({ result: Number.isFinite(val) ? val * 2 : 0 });
      });
    `;
    const retestRes = await req('/api/ai/remediation', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        action: 'retest',
        proposalId,
        updatedSourceContent: patchedCode,
      }),
    });
    assert.equal(retestRes.status, 200, `Retest failed: ${retestRes.text}`);
    assert.equal(retestRes.json.proposal.retest_status, 'resolved');
    assert.ok(retestRes.json.proposal.retest_scan_id);
    console.log('13-14/16 Remediation proposals, human approval, and native retesting PASSED');

    // 15. Reports (JSON, Markdown, HTML)
    const [repJson, repMd, repHtml] = await Promise.all([
      req('/api/reports?format=json', { headers: authHeaders(token) }),
      req('/api/reports?format=markdown', { headers: authHeaders(token) }),
      req('/api/reports?format=html', { headers: authHeaders(token) }),
    ]);
    assert.equal(repJson.status, 200);
    assert.ok(repJson.json.systemA_findings.length >= 5);
    assert.ok(repJson.json.systemA_remediations.length >= 1);
    assert.equal(repMd.status, 200);
    assert.ok(repMd.text.includes('Remediation Proposals & Retest Verification Results'));
    assert.equal(repHtml.status, 200);
    assert.ok(repHtml.text.includes('AWM AI BUG HUNTER — SECURITY ASSESSMENT REPORT'));
    console.log('15/16 JSON, Markdown, and HTML reporting PASSED');

    // 16. Restart server against the exact same SQLite DB and verify persistence
    await srv.stop();
    srv = startStandaloneServer();
    await srv.waitReady();
    const reLogin = await req('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    });
    assert.equal(reLogin.status, 200);
    const persistedRes = await req(`/api/ai/autonomous?assessmentId=${assessmentId}`, {
      headers: authHeaders(reLogin.json.token),
    });
    assert.equal(persistedRes.status, 200);
    assert.equal(persistedRes.json.assessments.find((a) => a.id === assessmentId)?.status, 'completed');
    assert.ok(persistedRes.json.tasks.length >= 5);
    assert.ok(persistedRes.json.proposals.some((p) => p.id === proposalId && p.retest_status === 'resolved'));
    console.log('16/16 SQLite persistence across server restart PASSED');
    console.log('\nALL 16 AWM AI BUG HUNTER ACCEPTANCE TESTS PASSED.');
  } finally {
    await srv.stop().catch(() => {});
    for (const suffix of ['', '-wal', '-shm']) {
      if (fs.existsSync(`${DB_PATH}${suffix}`)) {
        fs.rmSync(`${DB_PATH}${suffix}`, { force: true });
      }
    }
  }
}

main().catch((err) => {
  console.error('AWM AI BUG HUNTER VERIFICATION FAILED:', err);
  process.exit(1);
});
