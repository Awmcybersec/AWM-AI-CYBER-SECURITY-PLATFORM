import JSZip from 'jszip';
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

export interface MobileIssue {
  title: string;
  category: string;
  severity: Severity;
  detail: string;
  remediation: string;
}

const DANGEROUS_ANDROID_PERMISSIONS = [
  'android.permission.READ_SMS',
  'android.permission.RECEIVE_SMS',
  'android.permission.READ_CONTACTS',
  'android.permission.ACCESS_FINE_LOCATION',
  'android.permission.RECORD_AUDIO',
  'android.permission.CAMERA',
  'android.permission.READ_EXTERNAL_STORAGE',
  'android.permission.WRITE_EXTERNAL_STORAGE',
  'android.permission.REQUEST_INSTALL_PACKAGES',
];

function extractPrintableStringsFromAxml(buf: Buffer): string[] {
  // Parses UTF-16LE and UTF-8 ASCII strings from Android Binary XML (AXML) cleanly
  const strings = new Set<string>();
  const utf8Matches = buf.toString('latin1').match(/[A-Za-z0-9_.:/\-]{4,}/g) || [];
  for (const s of utf8Matches) strings.add(s);

  // Also scan UTF-16LE sequences common in AXML string pool
  const utf16Text = buf.toString('utf16le');
  const utf16Matches = utf16Text.match(/[A-Za-z0-9_.:/\-]{4,}/g) || [];
  for (const s of utf16Matches) strings.add(s);

  return Array.from(strings);
}

export async function runMobileApkAnalysis(params: {
  apkBuffer?: Buffer;
  manifestXmlText?: string;
  networkSecurityXmlText?: string;
  appLabel?: string;
  assetId?: string | null;
  organizationId?: string | null;
  departmentId?: string | null;
  startedBy: string;
}): Promise<{
  scanId: string;
  packageName: string;
  archiveEntries: string[];
  permissions: string[];
  signingFiles: string[];
  issues: MobileIssue[];
}> {
  if (!params.apkBuffer && !params.manifestXmlText) {
    throw new Error('Provide either a binary .apk file or AndroidManifest.xml content.');
  }

  const scanId = createScanJob({
    assetId: params.assetId ?? null,
    organizationId: params.organizationId ?? null,
    departmentId: params.departmentId ?? null,
    engineId: 'mobile',
    engineName: 'AWM Mobile Security Studio (Android Static)',
    mode: 'static',
    targetSummary: params.appLabel || 'Android APK / Manifest',
    config: { hasApkBinary: Boolean(params.apkBuffer), dynamicRuntimeAvailable: false },
    startedBy: params.startedBy,
  });

  try {
    const controller = registerScanAbortController(scanId);
    if (controller.signal.aborted || isScanCancelled(scanId)) {
      throw new Error('Mobile APK analysis cancelled or timed out.');
    }
    let manifestXml = params.manifestXmlText || '';
    let networkConfigXml = params.networkSecurityXmlText || '';
    const archiveEntries: string[] = [];
    const signingFiles: string[] = [];
    let manifestStrings: string[] = [];
    const embeddedSecretHits: string[] = [];

    if (params.apkBuffer) {
      if (params.apkBuffer.byteLength > 25 * 1024 * 1024) {
        throw new Error('APK archive exceeds 25MB limit.');
      }

      const MAX_APK_ENTRIES = 4000;
      const MAX_UNCOMPRESSED_BYTES = 50 * 1024 * 1024;
      const MAX_SINGLE_ENTRY_BYTES = 10 * 1024 * 1024;

      const zip = await JSZip.loadAsync(params.apkBuffer);
      const allEntries = Object.values(zip.files);
      if (allEntries.length > MAX_APK_ENTRIES) {
        throw new Error(`APK archive contains ${allEntries.length} entries, exceeding safe limit of ${MAX_APK_ENTRIES}.`);
      }

      let declaredTotalBytes = 0;
      let totalUncompressedBytes = 0;

      for (const entry of allEntries) {
        if (controller.signal.aborted || isScanCancelled(scanId)) {
          throw new Error('Mobile APK analysis cancelled or timed out.');
        }
        const name = entry.name;
        if (
          name.startsWith('/') ||
          name.startsWith('\\') ||
          name.includes('\0') ||
          /(^|[\\/])\.\.([\\/]|$)/.test(name)
        ) {
          throw new Error(`Unsafe archive path traversal entry rejected: ${name.slice(0, 120)}`);
        }

        const internalData = (entry as unknown as { _data?: { uncompressedSize?: number } })._data;
        if (internalData?.uncompressedSize) {
          declaredTotalBytes += internalData.uncompressedSize;
          if (declaredTotalBytes > MAX_UNCOMPRESSED_BYTES) {
            throw new Error('Potential ZIP bomb detected: declared uncompressed size exceeds 50MB limit.');
          }
        }

        archiveEntries.push(name);
        if (/^META-INF\/.*\.(?:RSA|DSA|EC|SF)$/i.test(name)) {
          signingFiles.push(name);
        }
      }

      const readBoundedZipEntry = (entry: JSZip.JSZipObject, maxEntryBytes: number, collectBuffer = true): Promise<Buffer> => {
        return new Promise((resolve, reject) => {
          const stream = entry.nodeStream('nodebuffer');
          const chunks: Buffer[] = [];
          let entryBytes = 0;
          let failed = false;

          const fail = (msg: string) => {
            if (failed) return;
            failed = true;
            try {
              (stream as unknown as { pause?: () => void }).pause?.();
            } catch {
              // ignore
            }
            reject(new Error(msg));
          };

          stream.on('data', (chunk: Buffer | Uint8Array) => {
            if (failed) return;
            const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
            entryBytes += buf.byteLength;
            totalUncompressedBytes += buf.byteLength;
            if (totalUncompressedBytes > MAX_UNCOMPRESSED_BYTES) {
              fail('Potential ZIP bomb detected: cumulative uncompressed size exceeds 50MB limit.');
              return;
            }
            if (entryBytes > maxEntryBytes) {
              fail(`Archive entry "${entry.name}" exceeds single-file decompression limit.`);
              return;
            }
            if (collectBuffer) {
              chunks.push(buf);
            }
          });

          stream.on('end', () => {
            if (!failed) resolve(collectBuffer ? Buffer.concat(chunks) : Buffer.alloc(0));
          });

          stream.on('error', (err) => {
            if (!failed) reject(err);
          });
        });
      };

      const manifestEntry = zip.file('AndroidManifest.xml');
      if (manifestEntry && !manifestEntry.dir) {
        const buf = await readBoundedZipEntry(manifestEntry, MAX_SINGLE_ENTRY_BYTES);
        const asText = buf.toString('utf8');
        if (asText.includes('<manifest')) {
          manifestXml = asText;
        } else {
          manifestStrings = extractPrintableStringsFromAxml(buf);
        }
      }

      const nscEntry = zip.file('res/xml/network_security_config.xml');
      if (nscEntry && !nscEntry.dir) {
        const buf = await readBoundedZipEntry(nscEntry, 2 * 1024 * 1024);
        networkConfigXml = buf.toString('utf8');
      }

      let textFilesInspected = 0;
      for (const entry of allEntries) {
        if (entry.dir) continue;
        if (entry.name === 'AndroidManifest.xml' || entry.name === 'res/xml/network_security_config.xml') continue;

        const isInspectable = /\.(?:xml|json|properties|txt|js)$/i.test(entry.name) || entry.name === 'classes.dex';
        if (isInspectable && textFilesInspected < 150) {
          textFilesInspected++;
          const buf = await readBoundedZipEntry(entry, MAX_SINGLE_ENTRY_BYTES, true);
          const raw = buf.subarray(0, 512000).toString('latin1');
          const secretMatch = /(?:AIza[0-9A-Za-z\-_]{30,}|AKIA[0-9A-Z]{16}|sk_live_[0-9a-zA-Z]{20,})/.exec(raw);
          if (secretMatch) {
            const s = secretMatch[0];
            embeddedSecretHits.push(`${entry.name} (${s.slice(0, 4)}••••${s.slice(-4)})`);
          }
        } else {
          // Verify actual inflated byte count for all non-text entries to defeat forged-header ZIP bombs
          await readBoundedZipEntry(entry, MAX_UNCOMPRESSED_BYTES, false);
        }
      }
    }

    const issues: MobileIssue[] = [];
    let packageName = params.appLabel || 'unknown.android.app';
    const permissions = new Set<string>();

    if (manifestXml) {
      const pkgMatch = /package=["']([^"']+)["']/i.exec(manifestXml);
      if (pkgMatch) packageName = pkgMatch[1];

      const permRegex = /<uses-permission[^>]*android:name=["']([^"']+)["']/gi;
      let pm: RegExpExecArray | null;
      while ((pm = permRegex.exec(manifestXml)) !== null) {
        permissions.add(pm[1]);
      }

      if (/android:debuggable=["']true["']/i.test(manifestXml)) {
        issues.push({
          title: 'Android Application Marked Debuggable (android:debuggable="true")',
          category: 'Mobile Configuration',
          severity: 'high',
          detail: 'Debuggable APKs allow debugger attachment and runtime memory inspection.',
          remediation: 'Set android:debuggable="false" for all release builds.',
        });
      }

      if (/android:allowBackup=["']true["']/i.test(manifestXml)) {
        issues.push({
          title: 'Android Backup Enabled (android:allowBackup="true")',
          category: 'Mobile Data Protection',
          severity: 'medium',
          detail: 'Application data may be backed up via adb backup unless restricted.',
          remediation: 'Set android:allowBackup="false" or configure strict dataExtractionRules.',
        });
      }

      if (/android:usesCleartextTraffic=["']true["']/i.test(manifestXml)) {
        issues.push({
          title: 'Cleartext HTTP Traffic Permitted (usesCleartextTraffic="true")',
          category: 'Transport Security',
          severity: 'high',
          detail: 'Application permits unencrypted HTTP network requests.',
          remediation: 'Set android:usesCleartextTraffic="false" and enforce HTTPS via networkSecurityConfig.',
        });
      }

      const compRegex = /<(activity|service|receiver|provider)([^>]*)>/gi;
      let cm: RegExpExecArray | null;
      while ((cm = compRegex.exec(manifestXml)) !== null) {
        const compType = cm[1];
        const attrs = cm[2];
        const nameMatch = /android:name=["']([^"']+)["']/i.exec(attrs);
        const exportedTrue = /android:exported=["']true["']/i.test(attrs);
        const hasPerm = /android:permission=["'][^"']+["']/i.test(attrs);
        if (exportedTrue && !hasPerm && !/MAIN/.test(attrs)) {
          issues.push({
            title: `Exported ${compType} Without Permission Guard (${nameMatch?.[1] || 'component'})`,
            category: 'Exported Android Components',
            severity: 'medium',
            detail: `Component ${nameMatch?.[1] || compType} sets android:exported="true" without an explicit android:permission.`,
            remediation: 'Set android:exported="false" unless external IPC is intentionally required, and enforce signature permissions.',
          });
        }
      }
    } else if (manifestStrings.length > 0) {
      // Binary AXML heuristic extraction
      for (const s of manifestStrings) {
        if (s.startsWith('android.permission.')) permissions.add(s);
        if (/^[a-z][a-z0-9_]*(\.[a-z0-9_]+){2,}$/.test(s) && !s.startsWith('android.') && packageName === (params.appLabel || 'unknown.android.app')) {
          packageName = s;
        }
      }
      if (manifestStrings.includes('debuggable')) {
        issues.push({
          title: 'Binary Manifest Contains "debuggable" Attribute Flag',
          category: 'Mobile Configuration',
          severity: 'medium',
          detail: 'Binary AndroidManifest.xml references debuggable attribute; verify release manifest disables debugging.',
          remediation: 'Ensure android:debuggable="false" in production APK builds.',
        });
      }
    }

    const permList = Array.from(permissions);
    const highRiskPerms = permList.filter((p) => DANGEROUS_ANDROID_PERMISSIONS.includes(p));
    if (highRiskPerms.length >= 3) {
      issues.push({
        title: `Elevated Dangerous Permission Footprint (${highRiskPerms.length} sensitive permissions)`,
        category: 'Mobile Permissions',
        severity: 'medium',
        detail: `Requested permissions: ${highRiskPerms.join(', ')}`,
        remediation: 'Audit and remove unnecessary runtime permissions following least privilege.',
      });
    }

    if (networkConfigXml && /cleartextTrafficPermitted=["']true["']/i.test(networkConfigXml)) {
      issues.push({
        title: 'Network Security Config Permits Cleartext Traffic',
        category: 'Transport Security',
        severity: 'high',
        detail: 'network_security_config.xml explicitly sets cleartextTrafficPermitted="true".',
        remediation: 'Set cleartextTrafficPermitted="false" and configure certificate pinning for sensitive APIs.',
      });
    }

    for (const hit of embeddedSecretHits) {
      issues.push({
        title: `Embedded Credential Pattern Detected in APK Artifact (${hit})`,
        category: 'Embedded Secrets',
        severity: 'critical',
        detail: 'Static APK inspection identified an API key or secret token pattern (masked).',
        remediation: 'Remove static API secrets from mobile binaries and use backend token brokering.',
      });
    }

    if (params.apkBuffer && signingFiles.length === 0) {
      issues.push({
        title: 'No V1 META-INF Signing Certificate Files Detected',
        category: 'APK Signing',
        severity: 'info',
        detail: 'Archive lacks META-INF/*.RSA|EC entries (APK may use V2/V3 APK Signing Block or be unsigned).',
        remediation: 'Verify APK V2/V3 signature using apksigner before distribution.',
      });
    }

    const evId = recordEvidence({
      scanId,
      assetId: params.assetId ?? null,
      organizationId: params.organizationId ?? null,
      departmentId: params.departmentId ?? null,
      engineId: 'mobile',
      evidenceType: 'android_apk_static_report',
      title: `Android Static Analysis for ${packageName} (${issues.length} findings)`,
      content: { packageName, archiveEntriesCount: archiveEntries.length, permissions: permList, signingFiles, issues },
      rawExcerpt: `Package: ${packageName}\nPermissions: ${permList.join(', ') || 'None'}\nSigning Files: ${signingFiles.join(', ') || 'None'}\nFindings: ${issues.length}`,
    });

    for (const issue of issues) {
      if (issue.severity !== 'info') {
        recordFinding({
          scanId,
          assetId: params.assetId ?? null,
          organizationId: params.organizationId ?? null,
          departmentId: params.departmentId ?? null,
          engineId: 'mobile',
          title: issue.title,
          category: issue.category,
          severity: issue.severity,
          confidence: 'confirmed',
          affectedComponent: packageName,
          detectionMethod: 'AWM Android APK / Manifest Static Analyzer',
          evidenceId: evId,
          verificationInstructions: 'Inspect AndroidManifest.xml, network_security_config.xml, and APK signing metadata.',
          remediationGuidance: issue.remediation,
        });
      }
    }

    unregisterScanAbortController(scanId);
    completeScanJob(scanId);
    updateEngineHealth({
      engineId: 'mobile',
      status: 'OPERATIONAL',
      lastTestStatus: `Analyzed ${packageName} (${issues.length} issues, ${permList.length} permissions)`,
    });

    return { scanId, packageName, archiveEntries, permissions: permList, signingFiles, issues };
  } catch (err) {
    failScanJob(scanId, err instanceof Error ? err.message : 'Mobile APK analysis failed');
    unregisterScanAbortController(scanId);
    throw err;
  }
}
