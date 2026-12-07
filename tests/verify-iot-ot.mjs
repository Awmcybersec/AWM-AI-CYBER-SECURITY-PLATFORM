import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';

const PORT = 3015;
const BASE_URL = `http://127.0.0.1:${PORT}`;
const DB_PATH = `/tmp/awm-iot-ot-verify-${Date.now()}.db`;

function wait(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function api(path, token = null, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (token) headers.Authorization = `Bearer ${token}`;
  if (options.body && !headers['Content-Type']) headers['Content-Type'] = 'application/json';
  const response = await fetch(`${BASE_URL}${path}`, { ...options, headers });
  const text = await response.text();
  let json = {};
  try {
    json = JSON.parse(text);
  } catch {
    json = { raw: text };
  }
  return { status: response.status, json, text };
}

async function run() {
  const standaloneServer = '.next/standalone/server.js';
  assert.ok(fs.existsSync(standaloneServer), 'Standalone server missing; run npm run build first.');

  const server = spawn('node', [standaloneServer], {
    env: {
      ...process.env,
      PORT: String(PORT),
      HOSTNAME: '127.0.0.1',
      AWM_DB_PATH: DB_PATH,
      AWM_SECRET_KEY: 'awm-iot-ot-verify-secret-key-for-32b',
      GEMINI_API_KEY: '',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let logs = '';
  server.stdout.on('data', (data) => { logs += data.toString(); });
  server.stderr.on('data', (data) => { logs += data.toString(); });

  try {
    let healthy = false;
    for (let attempt = 0; attempt < 80; attempt++) {
      try {
        const response = await fetch(`${BASE_URL}/api/health`);
        if (response.ok) {
          healthy = true;
          break;
        }
      } catch {
        // Wait for the standalone server to bind.
      }
      await wait(250);
    }
    assert.ok(healthy, `Standalone server failed its health check.\n${logs}`);

    const setup = await api('/api/auth/setup', null, {
      method: 'POST',
      body: JSON.stringify({
        name: 'IoT OT Verification Admin',
        email: 'iot-ot-admin@awm.local',
        password: 'IotOtSecurePassword!2026',
        confirmPassword: 'IotOtSecurePassword!2026',
      }),
    });
    assert.equal(setup.status, 200, setup.text);
    const adminToken = setup.json.token;

    const viewer = await api('/api/admin/users', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        name: 'IoT OT Read-Only Viewer',
        email: 'iot-ot-viewer@awm.local',
        password: 'IotOtViewerPassword!2026',
        role: 'viewer',
      }),
    });
    assert.equal(viewer.status, 200, viewer.text);
    const viewerLogin = await api('/api/auth/login', null, {
      method: 'POST',
      body: JSON.stringify({ email: 'iot-ot-viewer@awm.local', password: 'IotOtViewerPassword!2026' }),
    });
    assert.equal(viewerLogin.status, 200, viewerLogin.text);

    const unauthenticated = await api('/api/engines/iot-ot');
    assert.equal(unauthenticated.status, 401);

    const validInventory = {
      sourceType: 'passive_sensor_export',
      devices: [
        {
          deviceId: 'plc-line-01',
          displayName: 'Packaging Line PLC',
          deviceClass: 'ot',
          ipAddress: '192.0.2.15',
          macAddress: '02:00:00:00:00:15',
          manufacturer: 'Example Controls',
          model: 'PLC-100',
          firmwareVersion: '1.2.0',
          criticality: 'high',
          protocols: [
            {
              name: 'modbus',
              port: 502,
              exposure: 'external',
              transportSecurity: 'cleartext',
              authentication: 'none',
            },
          ],
        },
        {
          deviceId: 'sensor-room-02',
          displayName: 'Room Temperature Sensor',
          deviceClass: 'iot',
          ipAddress: '192.0.2.22',
          manufacturer: 'Example Sensors',
          model: 'TEMP-2',
          firmwareVersion: '4.3.1',
          criticality: 'low',
          protocols: [
            {
              name: 'mqtt',
              port: 8883,
              exposure: 'internal',
              transportSecurity: 'encrypted',
              authentication: 'required',
            },
          ],
        },
      ],
    };

    const viewerWrite = await api('/api/engines/iot-ot', viewerLogin.json.token, {
      method: 'POST',
      body: JSON.stringify(validInventory),
    });
    assert.equal(viewerWrite.status, 403, 'Read-only viewer must not create IoT/OT assessments.');

    const firstAssessment = await api('/api/engines/iot-ot', adminToken, {
      method: 'POST',
      body: JSON.stringify(validInventory),
    });
    assert.equal(firstAssessment.status, 201, firstAssessment.text);
    assert.equal(firstAssessment.json.mode, 'passive');
    assert.equal(firstAssessment.json.networkProbesPerformed, false);
    assert.equal(firstAssessment.json.assessedDevices, 2);
    assert.equal(firstAssessment.json.discoveredAssets, 2);
    assert.ok(firstAssessment.json.findingCount >= 3);
    const scanId = firstAssessment.json.scanId;

    const inventoryList = await api('/api/engines/iot-ot', adminToken);
    assert.equal(inventoryList.status, 200);
    assert.equal(inventoryList.json.assets.length, 2);
    assert.equal(inventoryList.json.assets.find((asset) => asset.device_key === 'plc-line-01').latestAssessment.length, 3);

    const scanList = await api('/api/scans?engine_id=iot_ot', adminToken);
    const scan = scanList.json.scans.find((item) => item.id === scanId);
    assert.equal(scan?.status, 'completed');
    assert.equal(scan?.mode, 'passive');

    const findings = await api('/api/findings?engine_id=iot_ot', adminToken);
    assert.ok(findings.json.findings.length >= 3);
    assert.ok(findings.json.findings.every((finding) => finding.scan_id === scanId));
    assert.ok(findings.json.findings.every((finding) => finding.confidence === 'tentative'));

    const db = new DatabaseSync(DB_PATH, { readOnly: true });
    const evidence = db.prepare(
      "SELECT COUNT(*) AS count FROM evidence WHERE scan_id = ? AND engine_id = 'iot_ot' AND evidence_type = 'iot_ot_passive_inventory'"
    ).get(scanId);
    assert.equal(Number(evidence.count), 2);
    const persistedAssessment = db.prepare(
      'SELECT assessment_json FROM iot_ot_observations WHERE scan_id = ? AND asset_id = (SELECT id FROM iot_ot_assets WHERE device_key = ?)'
    ).get(scanId, 'plc-line-01');
    assert.equal(JSON.parse(persistedAssessment.assessment_json).length, 3);
    const engine = db.prepare("SELECT name FROM engine_health WHERE engine_id = 'iot_ot'").get();
    assert.match(engine.name, /IoT & OT Passive Inventory Assessment/);
    const moduleJson = db.prepare("SELECT enabled_modules_json FROM organizations WHERE id = 'org-default-enterprise'").get();
    assert.ok(JSON.parse(moduleJson.enabled_modules_json).includes('iot_ot'));
    const auditEvent = db.prepare(
      "SELECT COUNT(*) AS count FROM audit_logs WHERE action = 'IOT_OT_PASSIVE_INVENTORY_ASSESSED' AND resource_id = ?"
    ).get(scanId);
    assert.equal(Number(auditEvent.count), 1);
    db.close();

    const duplicateDevice = await api('/api/engines/iot-ot', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        sourceType: 'cmdb_import',
        devices: [validInventory.devices[0], { ...validInventory.devices[0], deviceId: 'PLC-LINE-01' }],
      }),
    });
    assert.equal(duplicateDevice.status, 400);

    const invalidAddress = await api('/api/engines/iot-ot', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        sourceType: 'manual_inventory',
        devices: [{ ...validInventory.devices[0], deviceId: 'bad-ip', ipAddress: '192.0.2.999' }],
      }),
    });
    assert.equal(invalidAddress.status, 400);

    const activeProbeRequest = await api('/api/engines/iot-ot', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        ...validInventory,
        targetUrl: 'http://127.0.0.1:22',
      }),
    });
    assert.equal(activeProbeRequest.status, 400, 'Unknown active target fields must not be accepted.');

    const oversizedPayload = await api('/api/engines/iot-ot', adminToken, {
      method: 'POST',
      body: 'x'.repeat(2 * 1024 * 1024 + 1),
    });
    assert.equal(oversizedPayload.status, 413);

    const updateInventory = await api('/api/engines/iot-ot', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        sourceType: 'cmdb_import',
        devices: [{ ...validInventory.devices[0], firmwareVersion: '1.2.1', protocols: [] }],
      }),
    });
    assert.equal(updateInventory.status, 201, updateInventory.text);
    assert.equal(updateInventory.json.discoveredAssets, 0);
    assert.equal(updateInventory.json.updatedAssets, 1);
    const afterUpdate = await api('/api/engines/iot-ot', adminToken);
    assert.equal(afterUpdate.json.assets.length, 2, 'Re-importing a stable device ID must update, not duplicate, inventory.');

    const mobileRegression = await api('/api/engines/mobile', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        manifestXmlText: '<manifest package="com.awm.regression"><application android:debuggable="true" /></manifest>',
      }),
    });
    assert.equal(mobileRegression.status, 200, mobileRegression.text);
    assert.ok(mobileRegression.json.issues.some((issue) => issue.title.includes('Marked Debuggable')));

    const organization = await api('/api/tenants', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        action: 'create_organization',
        name: 'IoT OT Isolated Tenant',
        category: 'enterprise',
        deploymentMode: 'private_cloud',
      }),
    });
    assert.equal(organization.status, 201, organization.text);
    const orgId = organization.json.organization.id;
    const verified = await api('/api/tenants', adminToken, {
      method: 'POST',
      body: JSON.stringify({ action: 'verify_organization', organizationId: orgId, decision: 'verified' }),
    });
    assert.equal(verified.status, 200, verified.text);
    const tenantUser = await api('/api/admin/users', adminToken, {
      method: 'POST',
      body: JSON.stringify({
        name: 'IoT OT Tenant Analyst',
        email: 'iot-ot-tenant@awm.local',
        password: 'TenantSecurePassword!2026',
        role: 'analyst',
        accountCategory: 'enterprise',
        organizationId: orgId,
        granularRole: 'org_admin',
      }),
    });
    assert.ok(tenantUser.status === 200 || tenantUser.status === 201, tenantUser.text);
    const tenantLogin = await api('/api/auth/login', null, {
      method: 'POST',
      body: JSON.stringify({ email: 'iot-ot-tenant@awm.local', password: 'TenantSecurePassword!2026' }),
    });
    assert.equal(tenantLogin.status, 200, tenantLogin.text);
    const tenantInventory = await api('/api/engines/iot-ot', tenantLogin.json.token);
    assert.equal(tenantInventory.status, 200);
    assert.equal(tenantInventory.json.assets.length, 0, 'Tenant inventory must be isolated.');
    const tenantFindings = await api('/api/findings?engine_id=iot_ot', tenantLogin.json.token);
    assert.equal(tenantFindings.status, 200);
    assert.equal(tenantFindings.json.findings.length, 0, 'Tenant findings must be isolated.');

    console.log('[PASS] Passive discovery import, tenant persistence, evidence/findings, validation, stable upsert, mobile regression, and tenant isolation.');
  } finally {
    if (server.exitCode === null) {
      server.kill('SIGTERM');
      await wait(300);
    }
    try {
      fs.unlinkSync(DB_PATH);
    } catch {
      // Test database cleanup only.
    }
    try {
      fs.unlinkSync(`${DB_PATH}-shm`);
      fs.unlinkSync(`${DB_PATH}-wal`);
    } catch {
      // SQLite WAL files may not exist after shutdown.
    }
  }
}

run().catch((error) => {
  console.error('IoT/OT acceptance suite failed:', error);
  process.exitCode = 1;
});
