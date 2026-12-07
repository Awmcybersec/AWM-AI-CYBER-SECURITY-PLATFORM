import yaml from 'yaml';
import {
  completeScanJob,
  createScanJob,
  failScanJob,
  isScanCancelled,
  recordEvidence,
  recordFinding,
  registerScanAbortController,
  updateEngineHealth,
  unregisterScanAbortController,
} from '@/lib/platform/jobs';
import type { Severity } from '@/lib/types';

export interface IacIssue {
  resource: string;
  format: 'terraform' | 'kubernetes' | 'docker_compose';
  title: string;
  category: string;
  severity: Severity;
  detail: string;
  remediation: string;
}

function analyzeTerraform(content: string): IacIssue[] {
  const issues: IacIssue[] = [];

  if (/resource\s+"aws_s3_bucket(?:_acl)?"[\s\S]{0,600}acl\s*=\s*"public-read(?:-write)?"/i.test(content)) {
    issues.push({
      resource: 'aws_s3_bucket',
      format: 'terraform',
      title: 'Public S3 Bucket ACL Configured (public-read / public-read-write)',
      category: 'Public Storage Exposure',
      severity: 'critical',
      detail: 'Terraform resource permits public S3 ACL access.',
      remediation: 'Set acl = "private" and attach aws_s3_bucket_public_access_block with all blocks = true.',
    });
  }

  if (/"Action"\s*:\s*"\*"[\s\S]{0,200}"Resource"\s*:\s*"\*"|actions\s*=\s*\[\s*"\*"\s*\][\s\S]{0,200}resources\s*=\s*\[\s*"\*"\s*\]/i.test(content)) {
    issues.push({
      resource: 'aws_iam_policy',
      format: 'terraform',
      title: 'Overly Permissive Wildcard IAM Policy (Action: *, Resource: *)',
      category: 'IAM Misconfiguration',
      severity: 'critical',
      detail: 'IAM policy grants unrestricted administrative permissions across all resources.',
      remediation: 'Apply least-privilege IAM actions and scoped resource ARNs.',
    });
  }

  if (/cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0\/0"\s*\]/i.test(content) && /(?:from_port\s*=\s*(?:22|3389|0)\b)/i.test(content)) {
    issues.push({
      resource: 'aws_security_group',
      format: 'terraform',
      title: 'Unrestricted Ingress (0.0.0.0/0) on Administrative or All Ports',
      category: 'Network Exposure',
      severity: 'high',
      detail: 'Security group opens port 22, 3389, or port 0 to the entire internet.',
      remediation: 'Restrict ingress CIDR blocks to trusted corporate/VPN IP ranges or Bastion/SSM.',
    });
  }

  if (/resource\s+"aws_(?:db_instance|ebs_volume|s3_bucket)"/i.test(content) && /storage_encrypted\s*=\s*false|encrypted\s*=\s*false/i.test(content)) {
    issues.push({
      resource: 'storage_encryption',
      format: 'terraform',
      title: 'Encryption at Rest Explicitly Disabled in Terraform',
      category: 'Encryption',
      severity: 'high',
      detail: 'storage_encrypted/encrypted attribute is set to false.',
      remediation: 'Enable KMS-backed encryption at rest (encrypted = true / storage_encrypted = true).',
    });
  }

  if (/resource\s+"aws_cloudtrail"[\s\S]{0,400}enable_logging\s*=\s*false/i.test(content)) {
    issues.push({
      resource: 'aws_cloudtrail',
      format: 'terraform',
      title: 'CloudTrail Audit Logging Disabled',
      category: 'Logging & Monitoring',
      severity: 'high',
      detail: 'Audit trail logging is disabled in Terraform configuration.',
      remediation: 'Set enable_logging = true and enable multi-region log file validation.',
    });
  }

  return issues;
}

function analyzeKubernetesAndCompose(content: string, formatHint?: 'kubernetes' | 'docker_compose'): IacIssue[] {
  const issues: IacIssue[] = [];
  const docs = yaml.parseAllDocuments(content);

  for (const doc of docs) {
    const obj = doc.toJS() as Record<string, unknown> | null;
    if (!obj || typeof obj !== 'object') continue;

    // Docker Compose checks
    if (obj.services && typeof obj.services === 'object' && (!formatHint || formatHint === 'docker_compose')) {
      for (const [svcName, svcRaw] of Object.entries(obj.services as Record<string, Record<string, unknown>>)) {
        if (!svcRaw) continue;
        if (svcRaw.privileged === true) {
          issues.push({
            resource: `compose.service.${svcName}`,
            format: 'docker_compose',
            title: `Docker Compose Service "${svcName}" Runs Privileged`,
            category: 'Container Isolation',
            severity: 'critical',
            detail: 'privileged: true grants full host device and kernel capability access.',
            remediation: 'Remove privileged: true and grant only minimal Linux capabilities if needed.',
          });
        }
        if (svcRaw.network_mode === 'host') {
          issues.push({
            resource: `compose.service.${svcName}`,
            format: 'docker_compose',
            title: `Docker Compose Service "${svcName}" Uses Host Network`,
            category: 'Network Exposure',
            severity: 'high',
            detail: 'network_mode: host bypasses container network namespace isolation.',
            remediation: 'Use an isolated bridge network and explicit port bindings.',
          });
        }
        const vols = Array.isArray(svcRaw.volumes) ? svcRaw.volumes : [];
        if (vols.some((v) => String(v).includes('/var/run/docker.sock'))) {
          issues.push({
            resource: `compose.service.${svcName}`,
            format: 'docker_compose',
            title: `Docker Socket Mounted into "${svcName}"`,
            category: 'Privilege Escalation',
            severity: 'critical',
            detail: 'Mounting /var/run/docker.sock allows host-equivalent container escape.',
            remediation: 'Remove Docker socket mount or use a restricted read-only socket proxy.',
          });
        }
      }
    }

    // Kubernetes checks
    if (obj.kind && obj.spec) {
      const kind = String(obj.kind);
      const name = String((obj.metadata as Record<string, unknown> | undefined)?.name || 'unnamed');
      const spec = obj.spec as Record<string, unknown>;
      const podSpec =
        ((spec.template as Record<string, unknown> | undefined)?.spec as Record<string, unknown> | undefined) || spec;

      if (podSpec.hostNetwork === true || podSpec.hostPID === true) {
        issues.push({
          resource: `${kind}/${name}`,
          format: 'kubernetes',
          title: `Kubernetes ${kind} "${name}" Uses hostNetwork or hostPID`,
          category: 'Pod Security',
          severity: 'high',
          detail: 'Sharing host network/PID namespace weakens pod isolation.',
          remediation: 'Set hostNetwork: false and hostPID: false.',
        });
      }

      const containers = Array.isArray(podSpec.containers)
        ? (podSpec.containers as Array<Record<string, unknown>>)
        : [];
      for (const c of containers) {
        const sc = (c.securityContext || {}) as Record<string, unknown>;
        if (sc.privileged === true) {
          issues.push({
            resource: `${kind}/${name}/${String(c.name || 'container')}`,
            format: 'kubernetes',
            title: `Privileged Kubernetes Container "${String(c.name || 'container')}"`,
            category: 'Pod Security',
            severity: 'critical',
            detail: 'securityContext.privileged is set to true.',
            remediation: 'Set privileged: false, allowPrivilegeEscalation: false, and runAsNonRoot: true.',
          });
        }
        if (sc.runAsNonRoot !== true) {
          issues.push({
            resource: `${kind}/${name}/${String(c.name || 'container')}`,
            format: 'kubernetes',
            title: `Container "${String(c.name || 'container')}" Lacks runAsNonRoot: true`,
            category: 'Pod Security',
            severity: 'medium',
            detail: 'Container securityContext does not enforce non-root execution.',
            remediation: 'Set securityContext.runAsNonRoot: true and drop ALL capabilities.',
          });
        }
        if (!c.resources || !(c.resources as Record<string, unknown>).limits) {
          issues.push({
            resource: `${kind}/${name}/${String(c.name || 'container')}`,
            format: 'kubernetes',
            title: `Missing CPU/Memory Resource Limits on "${String(c.name || 'container')}"`,
            category: 'Availability / DoS',
            severity: 'low',
            detail: 'Unbounded container resources can starve node workloads.',
            remediation: 'Specify resources.limits.cpu and resources.limits.memory.',
          });
        }
      }
    }
  }

  return issues;
}

export function runCloudIacAnalysis(params: {
  iacFormat: 'terraform' | 'kubernetes' | 'docker_compose' | 'auto';
  content: string;
  filename?: string;
  assetId?: string | null;
  organizationId?: string | null;
  departmentId?: string | null;
  startedBy: string;
}): { scanId: string; issues: IacIssue[] } {
  if (!params.content.trim()) {
    throw new Error('IaC manifest content cannot be empty.');
  }
  if (Buffer.byteLength(params.content || '', 'utf8') > 1024 * 1024) {
    throw new Error('IaC manifest content exceeds 1MB analysis limit.');
  }

  const scanId = createScanJob({
    assetId: params.assetId ?? null,
    organizationId: params.organizationId ?? null,
    departmentId: params.departmentId ?? null,
    engineId: 'cloud_iac',
    engineName: `AWM Cloud & IaC Security (${params.iacFormat})`,
    mode: 'static',
    targetSummary: params.filename || `IaC (${params.iacFormat})`,
    config: { iacFormat: params.iacFormat, localStaticOnly: true },
    startedBy: params.startedBy,
  });

  try {
    const controller = registerScanAbortController(scanId);
    if (controller.signal.aborted || isScanCancelled(scanId)) {
      throw new Error('Cloud/IaC analysis cancelled or timed out.');
    }
    let issues: IacIssue[] = [];
    if (params.iacFormat === 'terraform' || (params.iacFormat === 'auto' && /resource\s+"[a-z0-9_]+"/i.test(params.content))) {
      issues = [...issues, ...analyzeTerraform(params.content)];
    }
    if (params.iacFormat !== 'terraform') {
      issues = [
        ...issues,
        ...analyzeKubernetesAndCompose(
          params.content,
          params.iacFormat === 'auto' ? undefined : params.iacFormat
        ),
      ];
    }

    const evId = recordEvidence({
      scanId,
      assetId: params.assetId ?? null,
      organizationId: params.organizationId ?? null,
      departmentId: params.departmentId ?? null,
      engineId: 'cloud_iac',
      evidenceType: 'iac_static_findings',
      title: `Static IaC Analysis (${issues.length} findings)`,
      content: issues,
      rawExcerpt: issues.map((i) => `[${i.severity.toUpperCase()}] ${i.resource}: ${i.title}`).join('\n'),
    });

    for (const issue of issues) {
      recordFinding({
        scanId,
        assetId: params.assetId ?? null,
        organizationId: params.organizationId ?? null,
        departmentId: params.departmentId ?? null,
        engineId: 'cloud_iac',
        title: issue.title,
        category: issue.category,
        severity: issue.severity,
        confidence: 'confirmed',
        affectedComponent: `${params.filename || issue.format} :: ${issue.resource}`,
        detectionMethod: `AWM Local Static IaC Analyzer (${issue.format})`,
        evidenceId: evId,
        verificationInstructions: `Inspect ${issue.resource} in ${params.filename || 'supplied manifest'}.`,
        remediationGuidance: issue.remediation,
      });
    }

    unregisterScanAbortController(scanId);
    completeScanJob(scanId);
    updateEngineHealth({
      engineId: 'cloud_iac',
      status: 'OPERATIONAL',
      lastTestStatus: `Static IaC scan complete (${issues.length} findings)`,
    });

    return { scanId, issues };
  } catch (err) {
    failScanJob(scanId, err instanceof Error ? err.message : 'IaC analysis failed');
    unregisterScanAbortController(scanId);
    throw err;
  }
}
