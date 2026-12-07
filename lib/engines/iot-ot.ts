import crypto from 'node:crypto';
import { isIP } from 'node:net';
import { z } from 'zod';
import { getDb } from '@/lib/db';
import {
  completeScanJob,
  createScanJob,
  failScanJob,
  recordEvidence,
  recordFinding,
  registerScanAbortController,
  updateEngineHealth,
  writeAuditLog,
  unregisterScanAbortController,
} from '@/lib/platform/jobs';
import {
  canAccessTenantResource,
  filterTenantRows,
  getTenantScope,
  hasPermission,
} from '@/lib/tenant/rbac';
import type { UserRecord } from '@/lib/types';

const PROTOCOLS = [
  'bacnet',
  'coap',
  'dnp3',
  'ethernet_ip',
  'http',
  'https',
  'iec_104',
  'modbus',
  'mqtt',
  'opc_ua',
  's7comm',
  'snmp',
  'ssh',
  'telnet',
  'other',
] as const;

const DEVICE_CLASSES = [
  'iot',
  'ot',
  'network_appliance',
  'building_system',
  'medical_device',
  'unknown',
] as const;

const SOURCE_TYPES = [
  'passive_sensor_export',
  'readonly_management_export',
  'cmdb_import',
  'manual_inventory',
] as const;

const ProtocolSchema = z.object({
  name: z.enum(PROTOCOLS),
  port: z.number().int().min(1).max(65535).nullable().optional(),
  exposure: z.enum(['internal', 'external', 'unknown']).default('unknown'),
  transportSecurity: z.enum(['encrypted', 'cleartext', 'unknown']).default('unknown'),
  authentication: z.enum(['required', 'none', 'unknown']).default('unknown'),
}).strict();

const DeviceSchema = z.object({
  deviceId: z.string().trim().min(1).max(128),
  displayName: z.string().trim().min(1).max(160),
  deviceClass: z.enum(DEVICE_CLASSES),
  ipAddress: z.string().trim().max(64).optional(),
  macAddress: z.string().trim().max(32).optional(),
  manufacturer: z.string().trim().max(120).default(''),
  model: z.string().trim().max(120).default(''),
  firmwareVersion: z.string().trim().max(120).default(''),
  criticality: z.enum(['low', 'medium', 'high', 'critical', 'unknown']).default('unknown'),
  observedAt: z.string().datetime().optional(),
  protocols: z.array(ProtocolSchema).max(16).default([]),
}).strict().superRefine((device, ctx) => {
  if (device.ipAddress && isIP(device.ipAddress) === 0) {
    ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['ipAddress'], message: 'IP address must be a valid IPv4 or IPv6 literal.' });
  }
  if (device.macAddress && !/^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i.test(device.macAddress)) {
    ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['macAddress'], message: 'MAC address must contain six hexadecimal octets.' });
  }
});

export const IotOtInventorySchema = z.object({
  sourceType: z.enum(SOURCE_TYPES),
  devices: z.array(DeviceSchema).min(1).max(250),
}).strict().superRefine((input, ctx) => {
  const seen = new Set<string>();
  input.devices.forEach((device, index) => {
    const key = device.deviceId.trim().toLowerCase();
    if (seen.has(key)) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['devices', index, 'deviceId'],
        message: 'Device IDs must be unique within an inventory submission.',
      });
    }
    seen.add(key);
  });
});

export type IotOtInventoryInput = z.infer<typeof IotOtInventorySchema>;

interface IotOtIssue {
  title: string;
  severity: 'critical' | 'high' | 'medium';
  detail: string;
  remediation: string;
  protocol: string;
  port: number | null;
}

interface StoredIotOtAsset {
  id: string;
  organization_id: string;
  department_id: string | null;
  device_key: string;
  display_name: string;
  device_class: (typeof DEVICE_CLASSES)[number];
  ip_address: string | null;
  mac_address: string | null;
  manufacturer: string;
  model: string;
  firmware_version: string;
  criticality: string;
  protocols_json: string;
  source_type: (typeof SOURCE_TYPES)[number];
  first_seen_at: string;
  last_seen_at: string;
  last_assessed_at: string;
  last_scan_id: string;
  created_by: string;
  updated_by: string;
  created_at: string;
  updated_at: string;
}

const OT_CONTROL_PROTOCOLS = new Set(['bacnet', 'dnp3', 'ethernet_ip', 'iec_104', 'modbus', 'opc_ua', 's7comm']);

function assessDevice(device: IotOtInventoryInput['devices'][number], sourceType: IotOtInventoryInput['sourceType']): IotOtIssue[] {
  const issues: IotOtIssue[] = [];

  for (const protocol of device.protocols) {
    const isOtControlProtocol = OT_CONTROL_PROTOCOLS.has(protocol.name);
    const endpoint = `${protocol.name.toUpperCase()}${protocol.port ? ` port ${protocol.port}` : ''}`;
    const sourceContext = `The ${sourceType.replaceAll('_', ' ')} reports this condition; reachability and device configuration have not been independently verified.`;

    if (isOtControlProtocol && protocol.exposure === 'external') {
      issues.push({
        title: `OT control protocol reported externally exposed: ${endpoint}`,
        severity: 'high',
        detail: `${sourceContext} External exposure of an industrial control protocol increases the risk of unauthorized access or service disruption.`,
        remediation: 'Validate the reported exposure with the network owner, remove direct internet reachability, and require a managed secure access path.',
        protocol: protocol.name,
        port: protocol.port ?? null,
      });
    }

    if (protocol.transportSecurity === 'cleartext' && (isOtControlProtocol || protocol.exposure === 'external')) {
      issues.push({
        title: `Cleartext protocol reported for managed device service: ${endpoint}`,
        severity: protocol.exposure === 'external' ? 'high' : 'medium',
        detail: `${sourceContext} The inventory marks transport security as cleartext.`,
        remediation: 'Use an encrypted protocol or protected management tunnel and confirm the setting against device configuration.',
        protocol: protocol.name,
        port: protocol.port ?? null,
      });
    }

    if (protocol.authentication === 'none' && (isOtControlProtocol || protocol.exposure === 'external')) {
      issues.push({
        title: `Unauthenticated managed service reported: ${endpoint}`,
        severity: protocol.exposure === 'external' ? 'high' : 'medium',
        detail: `${sourceContext} The inventory marks this service as requiring no authentication.`,
        remediation: 'Require individual authentication, restrict the management plane to authorized segments, and validate the device policy.',
        protocol: protocol.name,
        port: protocol.port ?? null,
      });
    }
  }

  return issues;
}

export function assessIotOtInventory(user: UserRecord, input: IotOtInventoryInput) {
  if (!hasPermission(user, 'use_module')) {
    throw new Error('Access denied: missing permission to assess IoT/OT inventory.');
  }

  const scope = getTenantScope(user);
  const db = getDb();
  const now = new Date().toISOString();
  const devices = input.devices.map((device) => ({
    ...device,
    deviceKey: device.deviceId.trim().toLowerCase(),
    observedAt: device.observedAt || now,
  }));

  for (const device of devices) {
    if (Date.parse(device.observedAt) > Date.now() + 5 * 60_000) {
      throw new Error(`Observation timestamp for ${device.deviceId} is too far in the future.`);
    }

    const existing = db.prepare(
      'SELECT id, organization_id, department_id FROM iot_ot_assets WHERE organization_id = ? AND device_key = ?'
    ).get(scope.organizationId, device.deviceKey) as Pick<StoredIotOtAsset, 'id' | 'organization_id' | 'department_id'> | undefined;
    if (existing) {
      const access = canAccessTenantResource(user, existing);
      if (!access.allowed) throw new Error(access.reason || 'Access denied.');
    }
  }

  const scanId = createScanJob({
    organizationId: scope.organizationId,
    departmentId: scope.departmentId,
    engineId: 'iot_ot',
    engineName: 'AWM IoT & OT Passive Inventory Assessment',
    mode: 'passive',
    targetSummary: `${devices.length} supplied device record(s)`,
    config: { sourceType: input.sourceType, deviceCount: devices.length, networkProbesPerformed: false },
    startedBy: user.email,
  });
  let transactionOpen = false;
  const results: Array<{
    deviceId: string;
    assetId: string;
    findingIds: string[];
    findings: IotOtIssue[];
  }> = [];
  let newAssets = 0;
  let updatedAssets = 0;
  let findingCount = 0;
  const controller = registerScanAbortController(scanId);

  try {
    db.exec('BEGIN IMMEDIATE;');
    transactionOpen = true;

    for (const device of devices) {
      if (controller.signal.aborted) throw new Error('IoT/OT passive assessment cancelled or timed out.');
      const existing = db.prepare(
        'SELECT id, organization_id, department_id, last_seen_at FROM iot_ot_assets WHERE organization_id = ? AND device_key = ?'
      ).get(scope.organizationId, device.deviceKey) as
        | Pick<StoredIotOtAsset, 'id' | 'organization_id' | 'department_id' | 'last_seen_at'>
        | undefined;
      const assetId = existing?.id || crypto.randomUUID();
      const departmentId = existing ? existing.department_id : scope.departmentId;
      const observedAt = device.observedAt;
      const protocolsJson = JSON.stringify(device.protocols);
      const issues = assessDevice(device, input.sourceType);

      if (!existing) {
        db.prepare(`
          INSERT INTO iot_ot_assets (
            id, organization_id, department_id, device_key, display_name, device_class,
            ip_address, mac_address, manufacturer, model, firmware_version, criticality,
            protocols_json, source_type, first_seen_at, last_seen_at, last_assessed_at,
            last_scan_id, created_by, updated_by, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).run(
          assetId,
          scope.organizationId,
          departmentId,
          device.deviceKey,
          device.displayName,
          device.deviceClass,
          device.ipAddress || null,
          device.macAddress?.toUpperCase().replaceAll('-', ':') || null,
          device.manufacturer,
          device.model,
          device.firmwareVersion,
          device.criticality,
          protocolsJson,
          input.sourceType,
          observedAt,
          observedAt,
          now,
          scanId,
          user.email,
          user.email,
          now,
          now
        );
        newAssets++;
      } else {
        const updated = db.prepare(`
          UPDATE iot_ot_assets
          SET display_name = ?, device_class = ?, ip_address = ?, mac_address = ?,
              manufacturer = ?, model = ?, firmware_version = ?, criticality = ?,
              protocols_json = ?, source_type = ?, last_seen_at = ?, last_assessed_at = ?,
              last_scan_id = ?, updated_by = ?, updated_at = ?
          WHERE id = ? AND last_seen_at <= ?
        `).run(
          device.displayName,
          device.deviceClass,
          device.ipAddress || null,
          device.macAddress?.toUpperCase().replaceAll('-', ':') || null,
          device.manufacturer,
          device.model,
          device.firmwareVersion,
          device.criticality,
          protocolsJson,
          input.sourceType,
          observedAt,
          now,
          scanId,
          user.email,
          now,
          assetId,
          observedAt
        );
        if (Number(updated.changes || 0) > 0) updatedAssets++;
      }

      const evidenceId = recordEvidence({
        scanId,
        organizationId: scope.organizationId,
        departmentId,
        engineId: 'iot_ot',
        evidenceType: 'iot_ot_passive_inventory',
        title: `Passive inventory record: ${device.displayName}`,
        content: {
          sourceType: input.sourceType,
          observedAt,
          device: {
            deviceId: device.deviceId,
            displayName: device.displayName,
            deviceClass: device.deviceClass,
            ipAddress: device.ipAddress || null,
            macAddress: device.macAddress || null,
            manufacturer: device.manufacturer,
            model: device.model,
            firmwareVersion: device.firmwareVersion,
            criticality: device.criticality,
            protocols: device.protocols,
          },
          assessment: issues,
          independentlyVerified: false,
        },
        rawExcerpt: `Source: ${input.sourceType}; device: ${device.displayName}; observed: ${observedAt}; reported protocols: ${device.protocols.map((protocol) => protocol.name).join(', ') || 'none'}.`,
      });

      db.prepare(`
        INSERT INTO iot_ot_observations (
          id, asset_id, organization_id, department_id, scan_id, source_type,
          observed_at, assessment_json, evidence_id, created_by, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        crypto.randomUUID(),
        assetId,
        scope.organizationId,
        departmentId,
        scanId,
        input.sourceType,
        observedAt,
        JSON.stringify(issues),
        evidenceId,
        user.email,
        now
      );

      const findingIds: string[] = [];
      for (const issue of issues) {
        const finding = recordFinding({
          scanId,
          organizationId: scope.organizationId,
          departmentId,
          engineId: 'iot_ot',
          title: issue.title,
          category: 'IoT & OT Exposure',
          severity: issue.severity,
          confidence: 'tentative',
          affectedComponent: `${device.deviceKey}/${issue.protocol}/${issue.port ?? 'unspecified'}`,
          detectionMethod: 'AWM Passive IoT/OT Inventory Assessment',
          evidenceId,
          verificationInstructions: 'Verify the source observation with the device owner and authorized network telemetry before treating exposure as confirmed.',
          remediationGuidance: issue.remediation,
        });
        findingIds.push(finding.id);
        findingCount++;
      }

      results.push({
        deviceId: device.deviceId,
        assetId,
        findingIds,
        findings: issues,
      });
    }

    writeAuditLog({
      userId: user.id,
      userEmail: user.email,
      organizationId: scope.organizationId,
      departmentId: scope.departmentId,
      action: 'IOT_OT_PASSIVE_INVENTORY_ASSESSED',
      resourceType: 'scan_job',
      resourceId: scanId,
      details: { sourceType: input.sourceType, devices: devices.length, findings: findingCount },
    });

    db.exec('COMMIT;');
    transactionOpen = false;
  } catch (error) {
    if (transactionOpen) db.exec('ROLLBACK;');
    failScanJob(scanId, error instanceof Error ? error.message : 'IoT/OT inventory assessment failed.');
    unregisterScanAbortController(scanId);
    throw error;
  }

  unregisterScanAbortController(scanId);
  completeScanJob(scanId);
  updateEngineHealth({
    engineId: 'iot_ot',
    status: 'OPERATIONAL',
    lastTestStatus: `Passively assessed ${devices.length} supplied device record(s), ${findingCount} finding(s); no network probes performed.`,
  });

  return {
    scanId,
    mode: 'passive' as const,
    sourceType: input.sourceType,
    discoveredAssets: newAssets,
    updatedAssets,
    assessedDevices: devices.length,
    findingCount,
    networkProbesPerformed: false as const,
    results,
  };
}

export function listIotOtAssets(user: UserRecord) {
  const scope = getTenantScope(user);
  const db = getDb();
  const rows = db.prepare(`
    SELECT a.*,
           o.scan_id AS latest_scan_id,
           o.source_type AS latest_source_type,
           o.observed_at AS latest_observed_at,
           o.assessment_json AS latest_assessment_json,
           o.evidence_id AS latest_evidence_id
    FROM iot_ot_assets a
    LEFT JOIN iot_ot_observations o ON o.id = (
      SELECT id FROM iot_ot_observations
      WHERE asset_id = a.id
      ORDER BY observed_at DESC, created_at DESC
      LIMIT 1
    )
    WHERE a.organization_id = ?
    ORDER BY a.last_seen_at DESC
    LIMIT 500
  `).all(scope.organizationId) as Array<StoredIotOtAsset & {
    latest_scan_id: string | null;
    latest_source_type: string | null;
    latest_observed_at: string | null;
    latest_assessment_json: string | null;
    latest_evidence_id: string | null;
  }>;

  return filterTenantRows(user, rows).map((asset) => ({
    ...asset,
    protocols: JSON.parse(asset.protocols_json) as IotOtInventoryInput['devices'][number]['protocols'],
    latestAssessment: asset.latest_assessment_json ? JSON.parse(asset.latest_assessment_json) as IotOtIssue[] : [],
    protocols_json: undefined,
    latest_assessment_json: undefined,
  }));
}
