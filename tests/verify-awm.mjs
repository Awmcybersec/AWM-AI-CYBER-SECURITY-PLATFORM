import assert from 'node:assert/strict';
import JSZip from 'jszip';

const BASE = process.env.AWM_TEST_BASE_URL || 'http://127.0.0.1:3005';
const TEST_PORT = Number(new URL(BASE).port || 3005);

async function req(path, opts = {}) {
  const res = await fetch(`${BASE}${path}`, opts);
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    // non-json response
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

async function run() {
  const results = [];
  const check = (name, fn) => results.push({ name, fn });

  let adminToken = '';
  let viewerToken = '';
  let findingIds = [];

  check('1. Unauthenticated requests rejected (401)', async () => {
    const r1 = await req('/api/dashboard');
    assert.equal(r1.status, 401);
    const r2 = await req('/api/findings');
    assert.equal(r2.status, 401);
    const r3 = await req('/api/engines/web', { method: 'POST', body: '{}' });
    assert.equal(r3.status, 401);
  });

  check('2. Auth status, initial admin setup, login & RBAC enforcement', async () => {
    const st = await req('/api/auth/status');
    assert.equal(st.status, 200);
    assert.equal(st.json.initialized, false);

    const setup = await req('/api/auth/setup', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'eng.abdulkadir@awm.security',
        name: 'Eng. Abdulkadir Mohamud',
        password: 'AwmEnterprisePassword!2026',
      }),
    });
    assert.equal(setup.status, 200, setup.text);
    assert.ok(setup.json.token);
    adminToken = setup.json.token;

    // Second setup attempt must be rejected (403)
    const setup2 = await req('/api/auth/setup', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'attacker@evil.test',
        name: 'Attacker',
        password: 'Password1234!',
      }),
    });
    assert.equal(setup2.status, 403);

    // Create a viewer user
    const mkViewer = await req('/api/admin/users', {
      method: 'POST',
      headers: authHeaders(adminToken),
      body: JSON.stringify({
        email: 'viewer@awm.security',
        name: 'Audit Viewer',
        role: 'viewer',
        password: 'ViewerPassword!2026',
      }),
    });
    assert.equal(mkViewer.status, 200, mkViewer.text);

    // Login as viewer
    const vLogin = await req('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'viewer@awm.security',
        password: 'ViewerPassword!2026',
      }),
    });
    assert.equal(vLogin.status, 200);
    viewerToken = vLogin.json.token;

    // Viewer cannot create assets, run scans, or manage users
    const vAdmin = await req('/api/admin/users', {
      headers: authHeaders(viewerToken),
    });
    assert.equal(vAdmin.status, 403);

    const vScan = await req('/api/engines/sast', {
      method: 'POST',
      headers: authHeaders(viewerToken),
      body: JSON.stringify({ files: [{ filename: 'a.js', content: 'eval(x)' }] }),
    });
    assert.equal(vScan.status, 403);
  });

  check('3. Scope, SSRF metadata blocking & Human Approval gating', async () => {
    // Cloud metadata blocked
    const ssrf = await req('/api/engines/web', {
      method: 'POST',
      headers: authHeaders(adminToken),
      body: JSON.stringify({
        action: 'repeater',
        url: 'http://169.254.169.254/latest/meta-data/',
        method: 'GET',
      }),
    });
    assert.equal(ssrf.status, 400);

    // Unregistered external host rejected
    const unreg = await req('/api/engines/dast', {
      method: 'POST',
      headers: authHeaders(adminToken),
      body: JSON.stringify({
        targetUrl: 'https://unregistered-external-target.example.com',
        mode: 'passive',
      }),
    });
    assert.equal(unreg.status, 400);

    // Active scan without Human Approval must fail
    const noApproval = await req('/api/engines/web', {
      method: 'POST',
      headers: authHeaders(adminToken),
      body: JSON.stringify({
        action: 'scan',
        targetUrl: `${BASE}/api/fixtures/site`,
      }),
    });
    assert.equal(noApproval.status, 400);
    assert.match(noApproval.text, /Human Approval/i);

    // Approve active web_studio + individual active engines on asset-local-fixture
    for (const eng of [
      'web_studio',
      'dast',
      'network',
      'fuzzing',
      'sqli',
      'templates',
      'api_security',
      'auth_access',
      'websocket',
    ]) {
      const ap = await req('/api/approvals', {
        method: 'POST',
        headers: authHeaders(adminToken),
        body: JSON.stringify({
          asset_id: 'asset-local-fixture',
          engine_id: eng,
          scope_summary: 'Authorized local lab fixture E2E verification',
          justification: 'AWM E2E verification suite',
          auto_approve_if_authorized_lead: true,
        }),
      });
      assert.equal(ap.status, 200, `Approval failed for ${eng}: ${ap.text}`);
      assert.equal(ap.json.approval.status, 'approved');
    }
  });

  check('4. System B AI disabled — verify System A runs 100% independently', async () => {
    const dis = await req('/api/ai/providers', {
      method: 'POST',
      headers: authHeaders(adminToken),
      body: JSON.stringify({
        action: 'toggle',
        id: 'provider-gemini-default',
        enabled: false,
      }),
    });
    assert.equal(dis.status, 200);
    assert.equal(dis.json.provider.enabled, 0);

    // Confirm analyze rejects when disabled
    const an = await req('/api/ai/analyze', {
      method: 'POST',
      headers: authHeaders(adminToken),
      body: JSON.stringify({
        analysisType: 'executive_summary',
        findingIds: [],
      }),
    });
    assert.equal(an.status, 400);
  });

  check('5. Engine 1: AWM Web Security Studio (Proxy, History, Repeater, Intruder, SiteMap, Scanner)', async () => {
    // Repeater
    const rep = await req('/api/engines/web', {
      method: 'POST',
      headers: authHeaders(adminToken),
      body: JSON.stringify({
        action: 'repeater',
        url: `${BASE}/api/fixtures/site`,
        method: 'GET',
        headers: { 'X-AWM-Probe': 'e2e' },
      }),
    });
    assert.equal(rep.status, 200, rep.text);
    assert.equal(rep.json.exchange.statusCode, 200);

    // Proxy enqueue + forward + drop
    const pq1 = await req('/api/engines/web', {
      method: 'POST',
      headers: authHeaders(adminToken),
      body: JSON.stringify({
        action: 'proxy_enqueue',
        url: `${BASE}/api/fixtures/site/search?q=proxytest`,
        method: 'GET',
      }),
    });
    assert.equal(pq1.status, 200, pq1.text);
    assert.ok(pq1.json.queueId);
    const fwd = await req('/api/engines/web', {
      method: 'POST',
      headers: authHeaders(adminToken),
      body: JSON.stringify({
        action: 'proxy_resolve',
        queueId: pq1.json.queueId,
        resolveAction: 'forward',
      }),
    });
    assert.equal(fwd.status, 200, fwd.text);

    const pq2 = await req('/api/engines/web', {
      method: 'POST',
      headers: authHeaders(adminToken),
      body: JSON.stringify({
        action: 'proxy_enqueue',
        url: `${BASE}/api/fixtures/site/admin`,
        method: 'GET',
      }),
    });
    assert.equal(pq2.status, 200, pq2.text);
    const drp = await req('/api/engines/web', {
      method: 'POST',
      headers: authHeaders(adminToken),
      body: JSON.stringify({
        action: 'proxy_resolve',
        queueId: pq2.json.queueId,
        resolveAction: 'drop',
      }),
    });
    assert.equal(drp.status, 200, drp.text);

    // Intruder
    const intr = await req('/api/engines/web', {
      method: 'POST',
      headers: authHeaders(adminToken),
      body: JSON.stringify({
        action: 'intruder',
        urlTemplate: `${BASE}/api/fixtures/site/§path§`,
        method: 'GET',
        payloads: ['admin', 'backup', 'robots.txt'],
        matchRegex: 'sql|bak|Disallowed|admin',
      }),
    });
    assert.equal(intr.status, 200, intr.text);
    assert.equal(intr.json.results.length, 3);
    assert.ok(intr.json.results.some((r) => r.matched === true));

    // Web Vuln Scanner
    const scan = await req('/api/engines/web', {
      method: 'POST',
      headers: authHeaders(adminToken),
      body: JSON.stringify({
        action: 'scan',
        targetUrl: `${BASE}/api/fixtures/site`,
      }),
    });
    assert.equal(scan.status, 200, scan.text);
    assert.ok(scan.json.findingsCreated > 0);

    // History & SiteMap
    const hist = await req('/api/engines/web', { headers: authHeaders(adminToken) });
    assert.equal(hist.status, 200);
    assert.ok(hist.json.history.length >= 4);
    assert.ok(Object.keys(hist.json.siteMap).length >= 1);
  });

  check('6. Engine 2: AWM DAST Studio (Passive + Active + OpenAPI)', async () => {
    const passive = await req('/api/engines/dast', {
      method: 'POST',
      headers: authHeaders(adminToken),
      body: JSON.stringify({
        targetUrl: `${BASE}/api/fixtures/site`,
        mode: 'passive',
        maxDepth: 2,
        maxPages: 8,
      }),
    });
    assert.equal(passive.status, 200, passive.text);
    assert.ok(passive.json.discoveredEndpoints.length >= 1, `Got endpoints: ${passive.text}`);
    assert.ok(passive.json.alertsCreated > 0);

    const active = await req('/api/engines/dast', {
      method: 'POST',
      headers: authHeaders(adminToken),
      body: JSON.stringify({
        targetUrl: `${BASE}/api/fixtures/site`,
        mode: 'active',
        maxDepth: 2,
        maxPages: 8,
      }),
    });
    assert.equal(active.status, 200, active.text);
  });

  check('7. Engine 3: AWM Network Discovery Studio (TCP connect + banner)', async () => {
    const net = await req('/api/engines/network', {
      method: 'POST',
      headers: authHeaders(adminToken),
      body: JSON.stringify({
        targetHost: '127.0.0.1',
        profile: 'custom',
        customPorts: [TEST_PORT, 59999],
        timeoutMs: 1200,
      }),
    });
    assert.equal(net.status, 200, net.text);
    const pOpen = net.json.results.find((p) => p.port === TEST_PORT);
    assert.ok(pOpen && pOpen.state === 'open', `Port ${TEST_PORT} should be detected open: ${net.text}`);
  });

  check('8. Engine 4: AWM Fuzzing Studio', async () => {
    const fuzz = await req('/api/engines/fuzzing', {
      method: 'POST',
      headers: authHeaders(adminToken),
      body: JSON.stringify({
        urlTemplate: `${BASE}/api/fixtures/site/FUZZ`,
        mode: 'directory',
        wordlist: ['admin', 'backup', 'robots.txt', 'health', 'nonexistent_xyz'],
      }),
    });
    assert.equal(fuzz.status, 200, fuzz.text);
    assert.ok(fuzz.json.hits.some((r) => r.word === 'backup' && r.statusCode === 200), fuzz.text);
  });

  check('9. Engine 5: AWM SQL Security Studio (non-destructive indicators)', async () => {
    const sqli = await req('/api/engines/sqli', {
      method: 'POST',
      headers: authHeaders(adminToken),
      body: JSON.stringify({
        targetUrl: `${BASE}/api/fixtures/site/search?q=test`,
        parameter: 'q',
        method: 'GET',
      }),
    });
    assert.equal(sqli.status, 200, sqli.text);
    assert.ok(sqli.json.findingsCreated > 0, sqli.text);
  });

  check('10. Engine 6: AWM Vulnerability Template Scanner (YAML validate, save, run)', async () => {
    const yamlContent = `id: awm-custom-backup-check
info:
  name: Lab Backup File Exposure
  severity: high
  category: Information Disclosure
  description: Detects exposed lab backup file
  remediation: Restrict access to backup endpoints
http:
  - method: GET
    path: /api/fixtures/site/backup
    matchers_condition: and
    matchers:
      - type: status
        values: [200]
      - type: regex
        values: ['\\.sql\\.bak|\\.old']
`;
    const val = await req('/api/engines/templates', {
      method: 'POST',
      headers: authHeaders(adminToken),
      body: JSON.stringify({ action: 'validate', yamlContent }),
    });
    assert.equal(val.status, 200, val.text);
    assert.equal(val.json.valid, true, val.text);

    const runT = await req('/api/engines/templates', {
      method: 'POST',
      headers: authHeaders(adminToken),
      body: JSON.stringify({
        baseUrl: `${BASE}/api/fixtures/site`,
        customTemplateYaml: yamlContent,
      }),
    });
    assert.equal(runT.status, 200, runT.text);
    assert.ok(runT.json.matches.length >= 1, runT.text);
  });

  check('11. Engine 7 & 8: Recon Studio + DNS & TLS Analyzer', async () => {
    const recon = await req('/api/engines/recon', {
      method: 'POST',
      headers: authHeaders(adminToken),
      body: JSON.stringify({
        domain: 'localhost',
        includeSubdomains: false,
        includeCtLogs: false,
      }),
    });
    assert.equal(recon.status, 200, recon.text);

    const dnstls = await req('/api/engines/dns-tls', {
      method: 'POST',
      headers: authHeaders(adminToken),
      body: JSON.stringify({
        targetHost: 'localhost',
        port: TEST_PORT,
      }),
    });
    assert.equal(dnstls.status, 200, dnstls.text);
  });

  check('12. Engine 9: AWM API Security Studio (OpenAPI, GraphQL, BOLA)', async () => {
    const openApiRes = await fetch(`${BASE}/api/fixtures/api/openapi.json`);
    const openApiSpecText = await openApiRes.text();

    const apiSec = await req('/api/engines/api-security', {
      method: 'POST',
      headers: authHeaders(adminToken),
      body: JSON.stringify({
        baseUrl: `${BASE}/api/fixtures/api`,
        openApiSpecText,
        graphqlEndpoint: `${BASE}/api/fixtures/api/graphql`,
        bolaTemplateUrl: `${BASE}/api/fixtures/api/users/102`,
        tokenA: 'Bearer low-priv-user-101',
        tokenB: 'Bearer low-priv-user-102',
      }),
    });
    assert.equal(apiSec.status, 200, apiSec.text);
    assert.ok(apiSec.json.findingsCreated > 0, apiSec.text);
  });

  check('13. Engine 10 & 11: Auth & Access Control + JWT Security Analyzer', async () => {
    const authAc = await req('/api/engines/auth-access', {
      method: 'POST',
      headers: authHeaders(adminToken),
      body: JSON.stringify({
        protectedAdminUrl: `${BASE}/api/fixtures/api/admin/config`,
        lowPrivilegeToken: 'Bearer user-token',
        highPrivilegeToken: 'Bearer admin-lab-secret',
      }),
    });
    assert.equal(authAc.status, 200, authAc.text);

    const b64u = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
    const weakJwt = `${b64u({ alg: 'none', typ: 'JWT' })}.${b64u({ sub: '101', role: 'admin', password: 'leak' })}.`;
    const jwtRes = await req('/api/engines/jwt', {
      method: 'POST',
      headers: authHeaders(adminToken),
      body: JSON.stringify({ token: weakJwt, targetLabel: 'Lab Session Token' }),
    });
    assert.equal(jwtRes.status, 200, jwtRes.text);
    assert.ok(jwtRes.json.issues.length >= 2, jwtRes.text);
  });

  check('14. Engine 12: AWM SAST Studio (JS AST taint + Python/SQL patterns)', async () => {
    const sast = await req('/api/engines/sast', {
      method: 'POST',
      headers: authHeaders(adminToken),
      body: JSON.stringify({
        projectName: 'e2e-sast-sample',
        files: [
          {
            filename: 'server.js',
            content: `
function handle(req, res) {
  const userInput = req.query.cmd;
  const result = eval(userInput);
  document.getElementById('out').innerHTML = req.body.html;
  return res.send(result);
}
`,
          },
        ],
      }),
    });
    assert.equal(sast.status, 200, sast.text);
    assert.ok(sast.json.issues.length >= 2, sast.text);
  });

  check('15. Engine 13: AWM SCA & SBOM Studio (CycloneDX 1.5)', async () => {
    const sca = await req('/api/engines/sca', {
      method: 'POST',
      headers: authHeaders(adminToken),
      body: JSON.stringify({
        manifestType: 'npm',
        projectName: 'awm-sca-test',
        enableLiveOsv: false,
        manifestContent: JSON.stringify({
          name: 'test-app',
          version: '1.0.0',
          dependencies: {
            lodash: '4.17.15',
            express: '4.17.1',
          },
        }),
      }),
    });
    assert.equal(sca.status, 200, sca.text);
    assert.ok(sca.json.vulnerabilities.length >= 1, sca.text);
    assert.equal(sca.json.sbomCycloneDx.bomFormat, 'CycloneDX');
    assert.equal(sca.json.sbomCycloneDx.specVersion, '1.5');
  });

  check('16. Engine 14: AWM Secrets Scanner (with mandatory masking assertion)', async () => {
    const syntheticAws = ['AKIA', 'IOSFODNN7TEST987'].join('');
    const sec = await req('/api/engines/secrets', {
      method: 'POST',
      headers: authHeaders(adminToken),
      body: JSON.stringify({
        files: [
          {
            filename: '.env.prod',
            content: `AWS_ACCESS_KEY_ID=${syntheticAws}\n`,
          },
        ],
      }),
    });
    assert.equal(sec.status, 200, sec.text);
    assert.ok(sec.json.matches.length >= 1, sec.text);
    assert.equal(sec.text.includes(syntheticAws), false, 'Unmasked secret must NEVER appear in API response');
  });

  check('17. Engine 15 & 16: Container Security + Cloud & IaC Studio', async () => {
    const cont = await req('/api/engines/container', {
      method: 'POST',
      headers: authHeaders(adminToken),
      body: JSON.stringify({
        imageName: 'awm/test-service:latest',
        dockerfileContent: `FROM ubuntu:18.04\nUSER root\nENV API_SECRET=hardcoded_secret_value\nEXPOSE 22\n`,
        packageManifest: `openssl 1.1.1f\ncurl 7.68.0`,
      }),
    });
    assert.equal(cont.status, 200, cont.text);
    assert.ok(cont.json.issues.length >= 3, cont.text);

    const iac = await req('/api/engines/cloud-iac', {
      method: 'POST',
      headers: authHeaders(adminToken),
      body: JSON.stringify({
        iacFormat: 'terraform',
        filename: 'main.tf',
        content: `
resource "aws_security_group" "open_ssh" {
  ingress {
    from_port = 22
    to_port = 22
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_s3_bucket" "pub" {
  acl = "public-read"
}
`,
      }),
    });
    assert.equal(iac.status, 200, iac.text);
    assert.ok(iac.json.issues.length >= 2, iac.text);
  });

  check('18. Engine 17: AWM Mobile Security Studio (real .apk ZIP multipart upload)', async () => {
    const zip = new JSZip();
    zip.file(
      'AndroidManifest.xml',
      `<manifest package="com.awm.testapp"><application android:debuggable="true" android:allowBackup="true" android:usesCleartextTraffic="true"></application></manifest>`
    );
    zip.file(
      'res/xml/network_security_config.xml',
      `<network-security-config><base-config cleartextTrafficPermitted="true" /></network-security-config>`
    );
    zip.file('META-INF/CERT.RSA', 'synthetic-cert-bytes');
    const apkBytes = await zip.generateAsync({ type: 'nodebuffer' });

    const fd = new FormData();
    fd.append('apk', new Blob([apkBytes], { type: 'application/vnd.android.package-archive' }), 'awm-test.apk');
    fd.append('appLabel', 'awm-test.apk');

    const res = await fetch(`${BASE}/api/engines/mobile`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}` },
      body: fd,
    });
    const txt = await res.text();
    assert.equal(res.status, 200, txt);
    const data = JSON.parse(txt);
    assert.ok(data.issues.length >= 3, txt);
  });

  check('19. Engine 18 & 19: WebSocket Security + OAST Live Self-Test', async () => {
    const ws = await req('/api/engines/websocket', {
      method: 'POST',
      headers: authHeaders(adminToken),
      body: JSON.stringify({
        wsUrl: `ws://127.0.0.1:${TEST_PORT}/api/fixtures/site`,
      }),
    });
    assert.equal(ws.status, 200, ws.text);

    const oast = await req('/api/engines/oast', {
      method: 'POST',
      headers: authHeaders(adminToken),
      body: JSON.stringify({ action: 'self_test' }),
    });
    assert.equal(oast.status, 200, oast.text);
    assert.equal(oast.json.verified, true, oast.text);
  });

  check('20. Governance: Findings triage, Evidence vault, Engine health, Scan cancel, Reports & Audit', async () => {
    const fRes = await req('/api/findings', { headers: authHeaders(adminToken) });
    assert.equal(fRes.status, 200);
    assert.ok(fRes.json.findings.length >= 15, `Expected >=15 findings, got ${fRes.json.findings.length}`);
    findingIds = fRes.json.findings.slice(0, 3).map((f) => f.id);

    const triage = await req('/api/findings', {
      method: 'PATCH',
      headers: authHeaders(adminToken),
      body: JSON.stringify({ id: findingIds[0], status: 'verified' }),
    });
    assert.equal(triage.status, 200);

    const evRes = await req('/api/evidence', { headers: authHeaders(adminToken) });
    assert.equal(evRes.status, 200);
    assert.ok(evRes.json.evidence.length >= 15);

    const hRes = await req('/api/engines/health', { headers: authHeaders(adminToken) });
    assert.equal(hRes.status, 200);
    assert.ok(hRes.json.engines.length >= 19, `Expected >= 19 engines, got ${hRes.json.engines.length}`);

    const sRes = await req('/api/scans', { headers: authHeaders(adminToken) });
    assert.equal(sRes.status, 200);
    assert.ok(sRes.json.scans.length >= 15);

    // Test scan cancel endpoint on an existing scan id
    const cancelRes = await req(`/api/scans/${sRes.json.scans[0].id}/cancel`, {
      method: 'POST',
      headers: authHeaders(adminToken),
    });
    assert.equal(cancelRes.status, 200);

    // Reports JSON & Markdown
    const rJson = await req('/api/reports?format=json&include_ai=false', {
      headers: authHeaders(adminToken),
    });
    assert.equal(rJson.status, 200);
    assert.ok(rJson.json.systemA_findings.length > 0);
    assert.equal(rJson.json.systemB_aiHypotheses.length, 0);

    const rMd = await req('/api/reports?format=markdown&include_ai=false', {
      headers: authHeaders(adminToken),
    });
    assert.equal(rMd.status, 200);
    assert.match(rMd.text, /AWM AI CYBER SECURITY PLATFORM/);
    assert.match(rMd.text, /Eng\. Abdulkadir Mohamud/);

    // Dashboard & Audit
    const dash = await req('/api/dashboard', { headers: authHeaders(adminToken) });
    assert.equal(dash.status, 200);
    assert.ok(dash.json.metrics.totalFindings >= 15);

    const audit = await req('/api/audit', { headers: authHeaders(adminToken) });
    assert.equal(audit.status, 200);
    assert.ok(audit.json.logs.length > 0);
  });

  check('21. System B AI Provider Manager & graceful secret-state handling', async () => {
    const pGet = await req('/api/ai/providers', { headers: authHeaders(adminToken) });
    assert.equal(pGet.status, 200);
    assert.ok(pGet.json.providers.length >= 1);

    const testConn = await req('/api/ai/providers', {
      method: 'POST',
      headers: authHeaders(adminToken),
      body: JSON.stringify({ action: 'test', id: 'provider-gemini-default' }),
    });
    assert.equal(testConn.status, 200, testConn.text);
    assert.equal(typeof testConn.json.operational, 'boolean');
    assert.ok(typeof testConn.json.message === 'string' && testConn.json.message.length > 0);
  });

  let passed = 0;
  for (const item of results) {
    try {
      await item.fn();
      passed++;
      console.log(`PASS: ${item.name}`);
    } catch (err) {
      console.error(`FAIL: ${item.name}`);
      console.error(err);
      process.exitCode = 1;
    }
  }
  console.log(`\nSummary: ${passed}/${results.length} checks passed.`);
}

run();
