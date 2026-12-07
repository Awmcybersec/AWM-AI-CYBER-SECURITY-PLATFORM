import crypto from 'node:crypto';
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

export interface ContainerIssue {
  line: number;
  title: string;
  severity: Severity;
  detail: string;
  remediation: string;
}

const OS_PACKAGE_ADVISORIES: Array<{ pkg: string; pattern: RegExp; cve: string; severity: Severity; fix: string }> = [
  { pkg: 'openssl', pattern: /^(?:1\.1\.1[a-u]|3\.0\.[0-9])$/, cve: 'CVE-2023-5678', severity: 'high', fix: '3.0.15+' },
  { pkg: 'curl', pattern: /^(?:7\.|8\.[0-5]\.)/, cve: 'CVE-2023-38545', severity: 'critical', fix: '8.6.0+' },
  { pkg: 'zlib', pattern: /^1\.2\.(?:[0-9]|11)$/, cve: 'CVE-2022-37434', severity: 'high', fix: '1.2.13+' },
];

export function runContainerSecurityAnalysis(params: {
  dockerfileContent: string;
  packageManifest?: string;
  imageName?: string;
  assetId?: string | null;
  organizationId?: string | null;
  departmentId?: string | null;
  startedBy: string;
}): {
  scanId: string;
  analysisScope: 'static_dockerfile_and_manifest';
  baseImages: string[];
  exposedPorts: number[];
  issues: ContainerIssue[];
  osPackagesChecked: number;
  sbom: Record<string, unknown>;
} {
  if (!params.dockerfileContent.trim()) {
    throw new Error('Dockerfile content is required.');
  }
  const totalBytes =
    Buffer.byteLength(params.dockerfileContent || '', 'utf8') +
    Buffer.byteLength(params.packageManifest || '', 'utf8');
  if (totalBytes > 1024 * 1024) {
    throw new Error('Container manifest input exceeds 1MB analysis limit.');
  }

  const scanId = createScanJob({
    assetId: params.assetId ?? null,
    organizationId: params.organizationId ?? null,
    departmentId: params.departmentId ?? null,
    engineId: 'container',
    engineName: 'AWM Container Security Studio',
    mode: 'static',
    targetSummary: params.imageName || 'Dockerfile Static Inspection',
    config: { analysisType: 'static_only', hasOsManifest: Boolean(params.packageManifest) },
    startedBy: params.startedBy,
  });

  try {
    const controller = registerScanAbortController(scanId);
    const lines = params.dockerfileContent.split(/\r?\n/);
    const issues: ContainerIssue[] = [];
    const baseImages: string[] = [];
    const exposedPorts: number[] = [];
    let hasNonRootUser = false;
    let hasHealthcheck = false;

    for (let i = 0; i < lines.length; i++) {
      if (controller.signal.aborted || isScanCancelled(scanId)) {
        throw new Error('Container analysis cancelled or timed out.');
      }
      const raw = lines[i].trim();
      if (!raw || raw.startsWith('#')) continue;
      const lineNum = i + 1;

      if (/^FROM\s+/i.test(raw)) {
        const img = raw.replace(/^FROM\s+/i, '').split(/\s+AS\s+/i)[0].trim();
        baseImages.push(img);
        if (!img.includes(':') || /:latest\b/i.test(img)) {
          issues.push({
            line: lineNum,
            title: `Unpinned or ":latest" Base Image (${img})`,
            severity: 'medium',
            detail: 'Mutable image tags prevent deterministic builds and may introduce unverified layers.',
            remediation: 'Pin base images to an explicit version tag and SHA-256 digest.',
          });
        }
      }

      if (/^USER\s+/i.test(raw)) {
        const userVal = raw.replace(/^USER\s+/i, '').trim();
        if (userVal === 'root' || userVal === '0') {
          issues.push({
            line: lineNum,
            title: 'Container Explicitly Switches to Root User (USER root)',
            severity: 'high',
            detail: 'Running containerized processes as UID 0 increases container breakout impact.',
            remediation: 'Create and switch to a dedicated non-root user before CMD/ENTRYPOINT.',
          });
        } else {
          hasNonRootUser = true;
        }
      }

      if (/^EXPOSE\s+/i.test(raw)) {
        const ports = raw
          .replace(/^EXPOSE\s+/i, '')
          .split(/\s+/)
          .map((p) => parseInt(p.replace(/\/(tcp|udp)$/i, ''), 10))
          .filter((p) => !Number.isNaN(p));
        exposedPorts.push(...ports);
        for (const p of ports) {
          if ([22, 2375, 3306, 5432, 6379].includes(p)) {
            issues.push({
              line: lineNum,
              title: `Sensitive Port Exposed in Dockerfile (EXPOSE ${p})`,
              severity: 'medium',
              detail: `Port ${p} typically belongs to administrative or database services.`,
              remediation: 'Avoid exposing SSH or internal datastore ports from application container images.',
            });
          }
        }
      }

      if (/^ADD\s+https?:\/\//i.test(raw)) {
        issues.push({
          line: lineNum,
          title: 'Remote URL Fetched via ADD Instruction',
          severity: 'medium',
          detail: 'ADD over HTTP/HTTPS lacks checksum verification prior to unpacking.',
          remediation: 'Use curl/wget with explicit SHA-256 checksum verification or COPY from multi-stage build.',
        });
      }

      if (/^(?:ENV|ARG)\s+.*(?:PASSWORD|SECRET|API_KEY|TOKEN)\s*=?\s*\S+/i.test(raw)) {
        issues.push({
          line: lineNum,
          title: 'Potential Secret Hardcoded in Dockerfile ENV/ARG',
          severity: 'high',
          detail: 'ENV and ARG values persist in image layer history.',
          remediation: 'Pass secrets exclusively at runtime or via BuildKit --mount=type=secret.',
        });
      }

      if (/curl\s+.*\|\s*(?:sh|bash)/i.test(raw)) {
        issues.push({
          line: lineNum,
          title: 'Unverified Remote Script Execution (curl | sh)',
          severity: 'high',
          detail: 'Piping remote scripts directly into a shell bypasses integrity verification.',
          remediation: 'Download packages via signed OS repositories or verify checksums before execution.',
        });
      }

      if (/^HEALTHCHECK\s+/i.test(raw)) {
        hasHealthcheck = true;
      }
    }

    if (!hasNonRootUser) {
      issues.push({
        line: lines.length,
        title: 'Container Runs as Default Root (No Non-Root USER Directive)',
        severity: 'high',
        detail: 'Dockerfile lacks a non-root USER instruction.',
        remediation: 'Add a non-privileged user (e.g., USER 1001) at the end of the build stage.',
      });
    }

    if (!hasHealthcheck) {
      issues.push({
        line: lines.length,
        title: 'Missing HEALTHCHECK Instruction',
        severity: 'low',
        detail: 'No container HEALTHCHECK configured for runtime orchestration resilience.',
        remediation: 'Define a lightweight HEALTHCHECK probe.',
      });
    }

    // Optional OS package list inspection (apk/dpkg format: "pkg=ver" or "pkg ver")
    const parsedOsPkgs: Array<{ name: string; version: string }> = [];
    if (params.packageManifest?.trim()) {
      for (const l of params.packageManifest.split(/\r?\n/)) {
        const m = /^([A-Za-z0-9._\-]+)[=\s]+([0-9][A-Za-z0-9._\-+~]*)/.exec(l.trim());
        if (m) {
          parsedOsPkgs.push({ name: m[1].toLowerCase(), version: m[2] });
          for (const adv of OS_PACKAGE_ADVISORIES) {
            if (adv.pkg === m[1].toLowerCase() && adv.pattern.test(m[2])) {
              issues.push({
                line: 1,
                title: `Vulnerable OS Package in Image Manifest: ${m[1]}@${m[2]} (${adv.cve})`,
                severity: adv.severity,
                detail: `Installed OS package version matches known advisory ${adv.cve}.`,
                remediation: `Upgrade ${m[1]} to ${adv.fix} and rebuild image.`,
              });
            }
          }
        }
      }
    }

    const sbom = {
      bomFormat: 'CycloneDX',
      specVersion: '1.5',
      serialNumber: `urn:uuid:${crypto.randomUUID()}`,
      metadata: {
        component: { type: 'container', name: params.imageName || 'dockerfile-target' },
        properties: [{ name: 'awm:analysis_scope', value: 'static_dockerfile_and_manifest' }],
      },
      components: [
        ...baseImages.map((img) => ({ type: 'container', name: img })),
        ...parsedOsPkgs.map((p) => ({ type: 'library', name: p.name, version: p.version })),
      ],
    };

    const evId = recordEvidence({
      scanId,
      assetId: params.assetId ?? null,
      organizationId: params.organizationId ?? null,
      departmentId: params.departmentId ?? null,
      engineId: 'container',
      evidenceType: 'container_static_audit',
      title: `Container Static Analysis (${issues.length} findings)`,
      content: { analysisScope: 'static_dockerfile_and_manifest', baseImages, exposedPorts, issues, parsedOsPkgs },
      rawExcerpt: issues.map((i) => `Line ${i.line}: [${i.severity.toUpperCase()}] ${i.title}`).join('\n'),
    });

    for (const issue of issues) {
      recordFinding({
        scanId,
        assetId: params.assetId ?? null,
        organizationId: params.organizationId ?? null,
        departmentId: params.departmentId ?? null,
        engineId: 'container',
        title: issue.title,
        category: 'Container Security (Static)',
        severity: issue.severity,
        confidence: 'confirmed',
        affectedComponent: `${params.imageName || 'Dockerfile'}:${issue.line}`,
        detectionMethod: 'AWM Static Dockerfile & Package Manifest Analyzer',
        evidenceId: evId,
        verificationInstructions: `Inspect Dockerfile line ${issue.line} or image package manifest.`,
        remediationGuidance: issue.remediation,
      });
    }

    unregisterScanAbortController(scanId);
    completeScanJob(scanId);
    updateEngineHealth({
      engineId: 'container',
      status: 'OPERATIONAL',
      lastTestStatus: `Static container scan complete (${issues.length} issues, ${parsedOsPkgs.length} OS pkgs)`,
    });

    return {
      scanId,
      analysisScope: 'static_dockerfile_and_manifest',
      baseImages,
      exposedPorts,
      issues,
      osPackagesChecked: parsedOsPkgs.length,
      sbom,
    };
  } catch (err) {
    failScanJob(scanId, err instanceof Error ? err.message : 'Container analysis failed');
    unregisterScanAbortController(scanId);
    throw err;
  }
}
