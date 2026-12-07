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

export const SCA_ADVISORY_METADATA = {
  feedName: 'AWM Curated Vulnerability Intelligence + Optional OSV Live Query',
  lastUpdated: '2026-11-27T00:00:00Z',
};

interface KnownAdvisory {
  ecosystem: 'npm' | 'pypi' | 'maven' | 'nuget';
  packageName: string;
  vulnerableRangeNote: string;
  matchVersions: RegExp;
  cve: string;
  severity: Severity;
  title: string;
  fixedVersion: string;
}

const LOCAL_ADVISORIES: KnownAdvisory[] = [
  {
    ecosystem: 'npm',
    packageName: 'lodash',
    vulnerableRangeNote: '< 4.17.21',
    matchVersions: /^(?:[0-3]\.|4\.(?:[0-9]|1[0-6])\.|4\.17\.(?:[0-9]|1[0-9]|20)(?:$|-))/,
    cve: 'CVE-2021-23337',
    severity: 'high',
    title: 'Prototype Pollution & Command Injection in lodash',
    fixedVersion: '4.17.21',
  },
  {
    ecosystem: 'npm',
    packageName: 'axios',
    vulnerableRangeNote: '< 1.6.0',
    matchVersions: /^(?:0\.|1\.[0-5]\.)/,
    cve: 'CVE-2023-45857',
    severity: 'high',
    title: 'Cross-Site Request Forgery / Credential Exposure in axios',
    fixedVersion: '1.7.7',
  },
  {
    ecosystem: 'npm',
    packageName: 'jsonwebtoken',
    vulnerableRangeNote: '< 9.0.0',
    matchVersions: /^(?:[0-8]\.)/,
    cve: 'CVE-2022-23529',
    severity: 'high',
    title: 'Insecure Key Retrieval / Signature Verification Bypass in jsonwebtoken',
    fixedVersion: '9.0.2',
  },
  {
    ecosystem: 'pypi',
    packageName: 'pyyaml',
    vulnerableRangeNote: '< 5.4',
    matchVersions: /^(?:[0-4]\.|5\.[0-3](?:\.|$))/,
    cve: 'CVE-2020-14343',
    severity: 'critical',
    title: 'Arbitrary Code Execution via FullLoader in PyYAML',
    fixedVersion: '6.0.2',
  },
  {
    ecosystem: 'pypi',
    packageName: 'django',
    vulnerableRangeNote: '< 4.2.15',
    matchVersions: /^(?:[0-3]\.|4\.[01]\.|4\.2\.(?:[0-9]|1[0-4])(?:\.|$))/,
    cve: 'CVE-2024-42005',
    severity: 'high',
    title: 'SQL Injection Vulnerability in Django QuerySet',
    fixedVersion: '4.2.16',
  },
  {
    ecosystem: 'maven',
    packageName: 'org.apache.logging.log4j:log4j-core',
    vulnerableRangeNote: '2.0-beta9 to 2.14.1',
    matchVersions: /^2\.(?:[0-9]|1[0-4])\./,
    cve: 'CVE-2021-44228',
    severity: 'critical',
    title: 'Remote Code Execution via JNDI Lookup (Log4Shell)',
    fixedVersion: '2.23.1',
  },
  {
    ecosystem: 'nuget',
    packageName: 'Newtonsoft.Json',
    vulnerableRangeNote: '< 13.0.1',
    matchVersions: /^(?:[0-9]|1[0-2])\./,
    cve: 'CVE-2024-21907',
    severity: 'high',
    title: 'Stack Overflow DoS via Deeply Nested JSON in Newtonsoft.Json',
    fixedVersion: '13.0.3',
  },
];

export interface ParsedDependency {
  ecosystem: 'npm' | 'pypi' | 'maven' | 'nuget';
  name: string;
  version: string;
  direct: boolean;
  license?: string;
}

export interface ScaVulnerability {
  packageName: string;
  version: string;
  ecosystem: string;
  cve: string;
  severity: Severity;
  title: string;
  fixedVersion: string;
  source: string;
}

export function parseDependencyManifest(manifestType: string, content: string): ParsedDependency[] {
  const deps: ParsedDependency[] = [];
  const t = manifestType.toLowerCase();

  if (t === 'npm' || t === 'package.json') {
    const json = JSON.parse(content);
    if (json.packages && typeof json.packages === 'object') {
      // package-lock.json v2/v3
      for (const [pkgPath, info] of Object.entries(json.packages as Record<string, { version?: string; license?: string }>)) {
        if (!pkgPath) continue;
        const name = pkgPath.replace(/^.*node_modules\//, '');
        if (info?.version) {
          deps.push({
            ecosystem: 'npm',
            name,
            version: info.version,
            direct: !pkgPath.includes('node_modules/', pkgPath.indexOf('node_modules/') + 1),
            license: info.license,
          });
        }
      }
    } else {
      for (const section of ['dependencies', 'devDependencies']) {
        const block = json[section] as Record<string, string> | undefined;
        if (block) {
          for (const [name, ver] of Object.entries(block)) {
            deps.push({
              ecosystem: 'npm',
              name,
              version: String(ver).replace(/^[\^~>=<\s]+/, ''),
              direct: true,
              license: json.license,
            });
          }
        }
      }
    }
  } else if (t === 'pypi' || t === 'requirements.txt') {
    for (const rawLine of content.split(/\r?\n/)) {
      const line = rawLine.split('#')[0].trim();
      if (!line) continue;
      const m = /^([A-Za-z0-9_.\-]+)\s*(?:==|>=|<=|~=)\s*([A-Za-z0-9_.\-+]+)/.exec(line);
      if (m) {
        deps.push({ ecosystem: 'pypi', name: m[1].toLowerCase(), version: m[2], direct: true });
      }
    }
  } else if (t === 'maven' || t === 'pom.xml') {
    const depRegex = /<dependency>[\s\S]*?<groupId>([^<]+)<\/groupId>[\s\S]*?<artifactId>([^<]+)<\/artifactId>[\s\S]*?<version>([^<]+)<\/version>[\s\S]*?<\/dependency>/gi;
    let m: RegExpExecArray | null;
    while ((m = depRegex.exec(content)) !== null) {
      deps.push({
        ecosystem: 'maven',
        name: `${m[1].trim()}:${m[2].trim()}`,
        version: m[3].trim(),
        direct: true,
      });
    }
  } else if (t === 'nuget' || t === 'csproj') {
    const pkgRegex = /<PackageReference\s+Include=["']([^"']+)["']\s+Version=["']([^"']+)["']/gi;
    let m: RegExpExecArray | null;
    while ((m = pkgRegex.exec(content)) !== null) {
      deps.push({
        ecosystem: 'nuget',
        name: m[1].trim(),
        version: m[2].trim(),
        direct: true,
      });
    }
  }

  return deps;
}

export async function runScaAnalysis(params: {
  manifestType: 'npm' | 'pypi' | 'maven' | 'nuget';
  manifestContent: string;
  projectName?: string;
  enableLiveOsv?: boolean;
  assetId?: string | null;
  organizationId?: string | null;
  departmentId?: string | null;
  startedBy: string;
}): Promise<{
  scanId: string;
  dependencies: ParsedDependency[];
  vulnerabilities: ScaVulnerability[];
  licenseRisks: Array<{ packageName: string; license: string; risk: string }>;
  sbomCycloneDx: Record<string, unknown>;
  feedMetadata: typeof SCA_ADVISORY_METADATA;
}> {
  if (Buffer.byteLength(params.manifestContent || '', 'utf8') > 2 * 1024 * 1024) {
    throw new Error('Manifest content exceeds 2MB SCA limit.');
  }
  const deps = parseDependencyManifest(params.manifestType, params.manifestContent);
  if (deps.length === 0) {
    throw new Error('No dependencies parsed from manifest. Check manifest format and syntax.');
  }

  const effOrgId = params.organizationId || 'org-default-enterprise';
  const effDeptId = params.departmentId ?? null;

  const scanId = createScanJob({
    assetId: params.assetId ?? null,
    organizationId: effOrgId,
    departmentId: effDeptId,
    engineId: 'sca',
    engineName: `AWM SCA Studio (${params.manifestType})`,
    mode: 'static',
    targetSummary: params.projectName || `${params.manifestType} manifest (${deps.length} packages)`,
    config: { manifestType: params.manifestType, packageCount: deps.length, feed: SCA_ADVISORY_METADATA },
    startedBy: params.startedBy,
  });

  try {
    const controller = registerScanAbortController(scanId);
    if (controller.signal.aborted || isScanCancelled(scanId)) {
      throw new Error('SCA analysis cancelled or timed out.');
    }
    const vulnerabilities: ScaVulnerability[] = [];
    const licenseRisks: Array<{ packageName: string; license: string; risk: string }> = [];

    for (const dep of deps) {
      if (controller.signal.aborted || isScanCancelled(scanId)) {
        throw new Error('SCA analysis cancelled or timed out.');
      }
      for (const adv of LOCAL_ADVISORIES) {
        if (
          adv.ecosystem === dep.ecosystem &&
          adv.packageName.toLowerCase() === dep.name.toLowerCase() &&
          adv.matchVersions.test(dep.version)
        ) {
          vulnerabilities.push({
            packageName: dep.name,
            version: dep.version,
            ecosystem: dep.ecosystem,
            cve: adv.cve,
            severity: adv.severity,
            title: adv.title,
            fixedVersion: adv.fixedVersion,
            source: 'AWM Local Advisory Catalog',
          });
        }
      }

      if (dep.license && /(GPL-3|AGPL|SSPL)/i.test(dep.license)) {
        licenseRisks.push({
          packageName: dep.name,
          license: dep.license,
          risk: 'Strong copyleft license requires legal review for proprietary distribution.',
        });
      }
    }

    // Optional live OSV batch query
    if (params.enableLiveOsv) {
      const osvEcoMap: Record<string, string> = {
        npm: 'npm',
        pypi: 'PyPI',
        maven: 'Maven',
        nuget: 'NuGet',
      };
      try {
        const osvRes = await fetch('https://api.osv.dev/v1/querybatch', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          signal: controller.signal,
          body: JSON.stringify({
            queries: deps.slice(0, 30).map((d) => ({
              version: d.version,
              package: { name: d.name, ecosystem: osvEcoMap[d.ecosystem] },
            })),
          }),
        });
        if (osvRes.ok) {
          const data = (await osvRes.json()) as { results?: Array<{ vulns?: Array<{ id: string; summary?: string }> }> };
          data.results?.forEach((r, idx) => {
            const dep = deps[idx];
            for (const v of r.vulns || []) {
              if (!vulnerabilities.some((existing) => existing.cve === v.id && existing.packageName === dep.name)) {
                vulnerabilities.push({
                  packageName: dep.name,
                  version: dep.version,
                  ecosystem: dep.ecosystem,
                  cve: v.id,
                  severity: 'high',
                  title: v.summary || `OSV Advisory ${v.id} affecting ${dep.name}`,
                  fixedVersion: 'See OSV advisory',
                  source: 'OSV.dev Live Feed',
                });
              }
            }
          });
        }
      } catch {
        // Offline / restricted egress: local catalog remains authoritative
      }
    }

    const sbomCycloneDx = {
      bomFormat: 'CycloneDX',
      specVersion: '1.5',
      serialNumber: `urn:uuid:${crypto.randomUUID()}`,
      version: 1,
      metadata: {
        timestamp: new Date().toISOString(),
        tools: [{ vendor: 'AWM Cybersecurity', name: 'AWM SCA Studio', version: '1.0.0' }],
        component: { type: 'application', name: params.projectName || 'Analyzed Application' },
      },
      components: deps.map((d) => ({
        type: 'library',
        name: d.name,
        version: d.version,
        purl: `pkg:${d.ecosystem}/${d.name}@${d.version}`,
        ...(d.license ? { licenses: [{ license: { id: d.license } }] } : {}),
      })),
    };

    const evId = recordEvidence({
      scanId,
      assetId: params.assetId ?? null,
      organizationId: effOrgId,
      departmentId: effDeptId,
      engineId: 'sca',
      evidenceType: 'sca_sbom_advisories',
      title: `SCA Inventory (${deps.length} packages, ${vulnerabilities.length} CVEs)`,
      content: { dependencies: deps, vulnerabilities, licenseRisks, feedMetadata: SCA_ADVISORY_METADATA },
      rawExcerpt: vulnerabilities
        .map((v) => `${v.cve} [${v.severity.toUpperCase()}] ${v.packageName}@${v.version} -> upgrade to ${v.fixedVersion}`)
        .join('\n') || `Parsed ${deps.length} dependencies; no known vulnerabilities matched.`,
    });

    for (const vuln of vulnerabilities) {
      recordFinding({
        scanId,
        assetId: params.assetId ?? null,
        organizationId: effOrgId,
        departmentId: effDeptId,
        engineId: 'sca',
        title: `${vuln.cve}: ${vuln.title} (${vuln.packageName}@${vuln.version})`,
        category: 'Vulnerable Dependency',
        severity: vuln.severity,
        confidence: 'confirmed',
        affectedComponent: `${vuln.packageName}@${vuln.version}`,
        detectionMethod: `AWM SCA Dependency Matcher (${vuln.source})`,
        evidenceId: evId,
        verificationInstructions: `Verify installed version of ${vuln.packageName} in lockfile/manifest.`,
        remediationGuidance: `Upgrade ${vuln.packageName} to ${vuln.fixedVersion} or later.`,
      });
    }

    unregisterScanAbortController(scanId);
    completeScanJob(scanId);
    updateEngineHealth({
      engineId: 'sca',
      status: 'OPERATIONAL',
      lastTestStatus: `Scanned ${deps.length} dependencies (${vulnerabilities.length} CVEs)`,
    });

    return {
      scanId,
      dependencies: deps,
      vulnerabilities,
      licenseRisks,
      sbomCycloneDx,
      feedMetadata: SCA_ADVISORY_METADATA,
    };
  } catch (err) {
    failScanJob(scanId, err instanceof Error ? err.message : 'SCA analysis failed');
    unregisterScanAbortController(scanId);
    throw err;
  }
}
