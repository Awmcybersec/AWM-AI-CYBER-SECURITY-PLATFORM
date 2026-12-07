import { ChildProcess, spawn, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { EventEmitter } from 'node:events';
import { getDb } from '@/lib/db';
import { validateEngagementTarget } from '@/lib/intelligence/assets-and-paths';
import {
  getAwmProjectRoot,
  getEngagementWorkspaceRoot,
  tokenizeCommandLine,
  validateCommandSafety,
} from './local-executor';
import type {
  ExecutionRuntimeRecord,
  KaliInstallPolicy,
  KaliPackageCatalogItem,
  KaliPackageStatus,
  RuntimeStatus,
  TerminalExecutionRecord,
  ToolCapabilityInfo,
} from '@/lib/types';

export const KALI_ROOTFS = path.resolve(process.env.AWM_KALI_ROOT || process.env.KALI_ROOT || '/opt/awm-kali/rootfs');
export const KALI_BASE_DIR = path.dirname(KALI_ROOTFS);
export const KALI_UID = 10001;
export const KALI_GID = 10001;
export const KALI_USER = 'awmkali';
export const KALI_HOME = '/home/awmkali';
export const KALI_WORKSPACE_MOUNT = '/workspace';
const PTY_BRIDGE_IN_CHROOT = '/usr/local/lib/awm-pty-bridge.py';
const MAX_LOG_BYTES = 256 * 1024;
const MAX_PTY_SCROLLBACK_BYTES = 128 * 1024;
const DEFAULT_CMD_TIMEOUT_MS = 60_000;
const MAX_CMD_TIMEOUT_MS = 180_000;

export interface KaliToolSpec {
  tool: string;
  binary: string;
  packageName: string;
  category: string;
  versionArgs: string[];
  allowInstall: boolean;
}

export interface KaliPackageCatalogSpec {
  packageName: string;
  name: string;
  binary: string;
  category: string;
  description: string;
  versionArgs: string[];
  isMetapackage?: boolean;
  estimatedSizeMb: number;
  allowInstall: boolean;
  allowRemove: boolean;
  requiresWirelessNic?: boolean;
  licenseRequired?: boolean;
  unsupportedInContainer?: boolean;
  capabilityNote?: string;
}

export const KALI_PACKAGE_CATALOG: KaliPackageCatalogSpec[] = [
  // Core Shell & Runtime
  { packageName: 'bash', name: 'Bash Shell', binary: 'bash', category: 'Core Desktop & Runtime', description: 'Primary POSIX/GNU shell runtime', versionArgs: ['--version'], estimatedSizeMb: 4, allowInstall: false, allowRemove: false },
  { packageName: 'python3', name: 'Python 3', binary: 'python3', category: 'Core Desktop & Runtime', description: 'Core Python scripting & PTY bridge interpreter', versionArgs: ['--version'], estimatedSizeMb: 25, allowInstall: false, allowRemove: false },
  { packageName: 'python3-pip', name: 'pip3', binary: 'pip3', category: 'Core Desktop & Runtime', description: 'Python security package installer', versionArgs: ['--version'], estimatedSizeMb: 18, allowInstall: true, allowRemove: true },
  { packageName: 'git', name: 'Git', binary: 'git', category: 'Core Desktop & Runtime', description: 'Repository cloning & source auditing', versionArgs: ['--version'], estimatedSizeMb: 32, allowInstall: true, allowRemove: true },
  { packageName: 'jq', name: 'jq', binary: 'jq', category: 'Core Desktop & Runtime', description: 'Structured JSON CLI processor', versionArgs: ['--version'], estimatedSizeMb: 2, allowInstall: true, allowRemove: true },
  { packageName: 'xfce4-terminal', name: 'XFCE Terminal', binary: 'xfce4-terminal', category: 'Core Desktop & Runtime', description: 'Kali XFCE GUI terminal emulator', versionArgs: ['--version'], estimatedSizeMb: 12, allowInstall: false, allowRemove: false },
  { packageName: 'firefox-esr', name: 'Firefox ESR', binary: 'firefox-esr', category: 'Core Desktop & Runtime', description: 'Kali GUI browser for web app security testing', versionArgs: ['--version'], estimatedSizeMb: 210, allowInstall: true, allowRemove: false },

  // Information Gathering & Recon
  { packageName: 'nmap', name: 'Nmap', binary: 'nmap', category: 'Information Gathering', description: 'Network host, port & service/NSE discovery', versionArgs: ['--version'], estimatedSizeMb: 28, allowInstall: true, allowRemove: true },
  { packageName: 'masscan', name: 'Masscan', binary: 'masscan', category: 'Information Gathering', description: 'High-speed asynchronous TCP port scanner', versionArgs: ['--version'], estimatedSizeMb: 3, allowInstall: true, allowRemove: true, capabilityNote: 'Raw SYN packet mode requires CAP_NET_RAW; unprivileged sockets limited under gVisor.' },
  { packageName: 'bind9-dnsutils', name: 'DiG (DNS)', binary: 'dig', category: 'Information Gathering', description: 'Authoritative DNS lookup & zone diagnostic CLI', versionArgs: ['-v'], estimatedSizeMb: 8, allowInstall: true, allowRemove: true },
  { packageName: 'whois', name: 'WHOIS', binary: 'whois', category: 'Information Gathering', description: 'Domain & ASN registration intelligence', versionArgs: ['--version'], estimatedSizeMb: 1, allowInstall: true, allowRemove: true },
  { packageName: 'dnsrecon', name: 'DNSRecon', binary: 'dnsrecon', category: 'Information Gathering', description: 'DNS record, SRV & zone transfer enumeration', versionArgs: ['-h'], estimatedSizeMb: 12, allowInstall: true, allowRemove: true },
  { packageName: 'theharvester', name: 'theHarvester', binary: 'theHarvester', category: 'Information Gathering', description: 'OSINT domain, host & email enumeration', versionArgs: ['-h'], estimatedSizeMb: 65, allowInstall: true, allowRemove: true },
  { packageName: 'subfinder', name: 'Subfinder', binary: 'subfinder', category: 'Information Gathering', description: 'Fast passive subdomain discovery tool', versionArgs: ['-version'], estimatedSizeMb: 25, allowInstall: true, allowRemove: true },
  { packageName: 'amass', name: 'OWASP Amass', binary: 'amass', category: 'Information Gathering', description: 'In-depth attack surface & DNS mapping', versionArgs: ['-version'], estimatedSizeMb: 60, allowInstall: true, allowRemove: true },

  // Web Applications & Fuzzing
  { packageName: 'whatweb', name: 'WhatWeb', binary: 'whatweb', category: 'Web Application Testing', description: 'Web server, CMS & framework fingerprinter', versionArgs: ['--version'], estimatedSizeMb: 22, allowInstall: true, allowRemove: true },
  { packageName: 'nikto', name: 'Nikto', binary: 'nikto', category: 'Web Application Testing', description: 'Web server misconfiguration & exposure scanner', versionArgs: ['-Version'], estimatedSizeMb: 16, allowInstall: true, allowRemove: true },
  { packageName: 'ffuf', name: 'ffuf', binary: 'ffuf', category: 'Web Application Testing', description: 'Fast web directory, vhost & parameter fuzzer', versionArgs: ['-V'], estimatedSizeMb: 12, allowInstall: true, allowRemove: true },
  { packageName: 'gobuster', name: 'Gobuster', binary: 'gobuster', category: 'Web Application Testing', description: 'URI, DNS & vhost brute-force discovery', versionArgs: ['version'], estimatedSizeMb: 14, allowInstall: true, allowRemove: true },
  { packageName: 'wfuzz', name: 'Wfuzz', binary: 'wfuzz', category: 'Web Application Testing', description: 'Multi-payload HTTP security fuzzer', versionArgs: ['--version'], estimatedSizeMb: 24, allowInstall: true, allowRemove: true },
  { packageName: 'feroxbuster', name: 'Feroxbuster', binary: 'feroxbuster', category: 'Web Application Testing', description: 'Recursive content discovery scanner', versionArgs: ['--version'], estimatedSizeMb: 18, allowInstall: true, allowRemove: true },
  { packageName: 'wafw00f', name: 'wafw00f', binary: 'wafw00f', category: 'Web Application Testing', description: 'Web Application Firewall detection CLI', versionArgs: ['--version'], estimatedSizeMb: 8, allowInstall: true, allowRemove: true },
  { packageName: 'wpscan', name: 'WPScan', binary: 'wpscan', category: 'Web Application Testing', description: 'WordPress security & plugin vulnerability scanner', versionArgs: ['--version'], estimatedSizeMb: 95, allowInstall: true, allowRemove: true },
  { packageName: 'zaproxy', name: 'OWASP ZAP', binary: 'zaproxy', category: 'Web Application Testing', description: 'GUI DAST intercepting proxy & scanner', versionArgs: ['-version'], estimatedSizeMb: 380, allowInstall: true, allowRemove: true },
  { packageName: 'burpsuite', name: 'Burp Suite Community', binary: 'burpsuite', category: 'Web Application Testing', description: 'Interactive GUI web intercepting workbench (Free Edition)', versionArgs: ['--help'], estimatedSizeMb: 420, allowInstall: true, allowRemove: true },
  { packageName: 'burpsuite-pro', name: 'Burp Suite Professional', binary: 'burpsuite-pro', category: 'Web Application Testing', description: 'Commercial PortSwigger Burp Pro scanner (bring-your-own license)', versionArgs: ['--help'], estimatedSizeMb: 450, allowInstall: false, allowRemove: false, licenseRequired: true, capabilityNote: 'Commercial PortSwigger license required; use Burp Suite Community or AWM Web Security Studio.' },

  // Vulnerability & Database Assessment
  { packageName: 'nuclei', name: 'Nuclei', binary: 'nuclei', category: 'Vulnerability Analysis', description: 'ProjectDiscovery YAML vulnerability template scanner', versionArgs: ['-version'], estimatedSizeMb: 65, allowInstall: true, allowRemove: true },
  { packageName: 'sqlmap', name: 'SQLMap', binary: 'sqlmap', category: 'Database Assessment', description: 'Automated SQL injection detection engine', versionArgs: ['--version'], estimatedSizeMb: 35, allowInstall: true, allowRemove: true },
  { packageName: 'sqlite3', name: 'SQLite3 CLI', binary: 'sqlite3', category: 'Database Assessment', description: 'SQLite database inspection CLI', versionArgs: ['--version'], estimatedSizeMb: 4, allowInstall: true, allowRemove: true },
  { packageName: 'postgresql-client', name: 'PostgreSQL Client', binary: 'psql', category: 'Database Assessment', description: 'PostgreSQL client utilities', versionArgs: ['--version'], estimatedSizeMb: 14, allowInstall: true, allowRemove: true },
  { packageName: 'exploitdb', name: 'ExploitDB (searchsploit)', binary: 'searchsploit', category: 'Vulnerability Analysis', description: 'Local CVE & Exploit-DB archive lookup', versionArgs: ['-h'], estimatedSizeMb: 280, allowInstall: true, allowRemove: true },

  // Network & TLS Auditing
  { packageName: 'sslscan', name: 'SSLScan', binary: 'sslscan', category: 'Network & TLS Auditing', description: 'Fast TLS protocol, cipher & certificate scanner', versionArgs: ['--version'], estimatedSizeMb: 4, allowInstall: true, allowRemove: true },
  { packageName: 'testssl.sh', name: 'testssl.sh', binary: 'testssl', category: 'Network & TLS Auditing', description: 'Deep TLS cipher & vulnerability analyzer', versionArgs: ['--version'], estimatedSizeMb: 12, allowInstall: true, allowRemove: true },
  { packageName: 'netcat-openbsd', name: 'Netcat (OpenBSD)', binary: 'nc', category: 'Network & TLS Auditing', description: 'TCP/UDP banner & socket diagnostics', versionArgs: ['-h'], estimatedSizeMb: 1, allowInstall: true, allowRemove: true },
  { packageName: 'curl', name: 'cURL', binary: 'curl', category: 'Network & TLS Auditing', description: 'HTTP/TLS transfer and API diagnostics', versionArgs: ['--version'], estimatedSizeMb: 4, allowInstall: true, allowRemove: true },
  { packageName: 'wget', name: 'GNU Wget', binary: 'wget', category: 'Network & TLS Auditing', description: 'Non-interactive HTTP/HTTPS retriever', versionArgs: ['--version'], estimatedSizeMb: 4, allowInstall: true, allowRemove: true },
  { packageName: 'socat', name: 'Socat', binary: 'socat', category: 'Network & TLS Auditing', description: 'Bidirectional socket & TLS relay utility', versionArgs: ['-V'], estimatedSizeMb: 2, allowInstall: true, allowRemove: true },

  // Password Auditing
  { packageName: 'john', name: 'John the Ripper', binary: 'john', category: 'Password Auditing', description: 'Multi-format offline credential hash auditor', versionArgs: ['--list=build-info'], estimatedSizeMb: 42, allowInstall: true, allowRemove: true },
  { packageName: 'hashcat', name: 'Hashcat', binary: 'hashcat', category: 'Password Auditing', description: 'High-speed hash auditing (CPU fallback in container)', versionArgs: ['--version'], estimatedSizeMb: 55, allowInstall: true, allowRemove: true, capabilityNote: 'Runs in CPU/OpenCL mode when container lacks physical GPU passthrough.' },
  { packageName: 'hydra', name: 'THC-Hydra', binary: 'hydra', category: 'Password Auditing', description: 'Authorized protocol authentication testing tool', versionArgs: ['-h'], estimatedSizeMb: 12, allowInstall: true, allowRemove: true },
  { packageName: 'medusa', name: 'Medusa', binary: 'medusa', category: 'Password Auditing', description: 'Parallel modular authentication auditor', versionArgs: ['-V'], estimatedSizeMb: 6, allowInstall: true, allowRemove: true },
  { packageName: 'crunch', name: 'Crunch', binary: 'crunch', category: 'Password Auditing', description: 'Rule-based custom wordlist generator', versionArgs: ['-v'], estimatedSizeMb: 2, allowInstall: true, allowRemove: true },
  { packageName: 'wordlists', name: 'Kali Wordlists', binary: 'wordlists', category: 'Password Auditing', description: 'Standard Kali security wordlists (/usr/share/wordlists)', versionArgs: ['--help'], estimatedSizeMb: 145, allowInstall: true, allowRemove: true },

  // Sniffing & Packet Analysis
  { packageName: 'tshark', name: 'TShark', binary: 'tshark', category: 'Sniffing & Packet Analysis', description: 'Terminal Wireshark packet dissector (PCAP supported)', versionArgs: ['--version'], estimatedSizeMb: 95, allowInstall: true, allowRemove: true, capabilityNote: 'Offline PCAP analysis fully supported; live raw NIC promiscuous capture depends on CAP_NET_RAW.' },
  { packageName: 'wireshark', name: 'Wireshark GUI', binary: 'wireshark', category: 'Sniffing & Packet Analysis', description: 'Graphical PCAP & protocol analyzer in XFCE desktop', versionArgs: ['--version'], estimatedSizeMb: 165, allowInstall: true, allowRemove: true, capabilityNote: 'Offline PCAP inspection works cleanly in XFCE; live NIC sniffing depends on host CAP_NET_RAW.' },
  { packageName: 'tcpdump', name: 'tcpdump', binary: 'tcpdump', category: 'Sniffing & Packet Analysis', description: 'Command-line packet capture & filter utility', versionArgs: ['--version'], estimatedSizeMb: 3, allowInstall: true, allowRemove: true, capabilityNote: 'Live AF_PACKET capture may require host CAP_NET_RAW.' },

  // Exploitation Validation
  { packageName: 'metasploit-framework', name: 'Metasploit Framework', binary: 'msfconsole', category: 'Exploitation Validation', description: 'Modular vulnerability validation & auxiliary scanner suite', versionArgs: ['--version'], estimatedSizeMb: 920, allowInstall: true, allowRemove: true },

  // Forensics & Reverse Engineering
  { packageName: 'binwalk', name: 'Binwalk', binary: 'binwalk', category: 'Forensics & Reversing', description: 'Firmware extraction & binary entropy analyzer', versionArgs: ['--help'], estimatedSizeMb: 28, allowInstall: true, allowRemove: true },
  { packageName: 'libimage-exiftool-perl', name: 'ExifTool', binary: 'exiftool', category: 'Forensics & Reversing', description: 'Document, image & media metadata forensic extractor', versionArgs: ['-ver'], estimatedSizeMb: 16, allowInstall: true, allowRemove: true },
  { packageName: 'radare2', name: 'Radare2', binary: 'radare2', category: 'Forensics & Reversing', description: 'Binary disassembly, analysis & reverse engineering CLI', versionArgs: ['-v'], estimatedSizeMb: 68, allowInstall: true, allowRemove: true },
  { packageName: 'gdb', name: 'GDB Debugger', binary: 'gdb', category: 'Forensics & Reversing', description: 'GNU binary & crash analysis debugger', versionArgs: ['--version'], estimatedSizeMb: 45, allowInstall: true, allowRemove: true },
  { packageName: 'strace', name: 'strace', binary: 'strace', category: 'Forensics & Reversing', description: 'Linux system call & signal tracer', versionArgs: ['--version'], estimatedSizeMb: 4, allowInstall: true, allowRemove: true },
  { packageName: 'ltrace', name: 'ltrace', binary: 'ltrace', category: 'Forensics & Reversing', description: 'Dynamic shared library call tracer', versionArgs: ['--version'], estimatedSizeMb: 3, allowInstall: true, allowRemove: true },

  // Mobile & Container Security
  { packageName: 'apktool', name: 'Apktool', binary: 'apktool', category: 'Mobile & Container Security', description: 'Android APK manifest & smali reverse-engineering utility', versionArgs: ['--version'], estimatedSizeMb: 185, allowInstall: true, allowRemove: true },
  { packageName: 'adb', name: 'Android Debug Bridge', binary: 'adb', category: 'Mobile & Container Security', description: 'Android device & network-ADB diagnostic client', versionArgs: ['version'], estimatedSizeMb: 8, allowInstall: true, allowRemove: true },

  // Wireless Auditing (Capability-Bound in Container)
  { packageName: 'aircrack-ng', name: 'Aircrack-ng', binary: 'aircrack-ng', category: 'Wireless Auditing', description: '802.11 capture auditing suite', versionArgs: ['--help'], estimatedSizeMb: 12, allowInstall: true, allowRemove: true, requiresWirelessNic: true, capabilityNote: 'Live monitor-mode injection blocked without physical nl80211 Wi-Fi adapter; offline PCAP audit available via CLI.' },
  { packageName: 'wifite', name: 'Wifite', binary: 'wifite', category: 'Wireless Auditing', description: 'Automated wireless auditing wrapper', versionArgs: ['--help'], estimatedSizeMb: 16, allowInstall: false, allowRemove: true, requiresWirelessNic: true, capabilityNote: 'Requires physical monitor-mode Wi-Fi NIC unavailable in cloud/gVisor sandbox.' },

  // Official Kali Metapackages
  { packageName: 'kali-tools-top10', name: 'Kali Top 10 Metapackage', binary: 'nmap', category: 'Kali Metapackages', description: 'Curated 10 most essential Kali security tools (~1.2 GB)', versionArgs: ['--version'], isMetapackage: true, estimatedSizeMb: 1200, allowInstall: true, allowRemove: true },
  { packageName: 'kali-tools-information-gathering', name: 'Kali Information Gathering', binary: 'nmap', category: 'Kali Metapackages', description: 'OSINT, DNS, and network recon metapackage', versionArgs: ['--version'], isMetapackage: true, estimatedSizeMb: 1500, allowInstall: true, allowRemove: true },
  { packageName: 'kali-tools-web', name: 'Kali Web Applications', binary: 'whatweb', category: 'Kali Metapackages', description: 'Full Kali web application security metapackage', versionArgs: ['--version'], isMetapackage: true, estimatedSizeMb: 1800, allowInstall: true, allowRemove: true },
  { packageName: 'kali-tools-vulnerability', name: 'Kali Vulnerability Analysis', binary: 'nikto', category: 'Kali Metapackages', description: 'Vulnerability & configuration scanners metapackage', versionArgs: ['-Version'], isMetapackage: true, estimatedSizeMb: 1400, allowInstall: true, allowRemove: true },
  { packageName: 'kali-tools-database', name: 'Kali Database Assessment', binary: 'sqlmap', category: 'Kali Metapackages', description: 'Database & SQL auditing metapackage', versionArgs: ['--version'], isMetapackage: true, estimatedSizeMb: 650, allowInstall: true, allowRemove: true },
  { packageName: 'kali-tools-passwords', name: 'Kali Password Attacks', binary: 'john', category: 'Kali Metapackages', description: 'Credential & hash auditing metapackage', versionArgs: ['--list=build-info'], isMetapackage: true, estimatedSizeMb: 1100, allowInstall: true, allowRemove: true },
  { packageName: 'kali-tools-sniffing-spoofing', name: 'Kali Sniffing & Spoofing', binary: 'tshark', category: 'Kali Metapackages', description: 'Packet dissection & protocol analysis metapackage', versionArgs: ['--version'], isMetapackage: true, estimatedSizeMb: 900, allowInstall: true, allowRemove: true },
  { packageName: 'kali-tools-forensics', name: 'Kali Forensics', binary: 'binwalk', category: 'Kali Metapackages', description: 'Digital forensics & artifact recovery metapackage', versionArgs: ['--help'], isMetapackage: true, estimatedSizeMb: 1600, allowInstall: true, allowRemove: true },
  { packageName: 'kali-tools-reverse-engineering', name: 'Kali Reverse Engineering', binary: 'radare2', category: 'Kali Metapackages', description: 'Disassembly & binary reversing metapackage', versionArgs: ['-v'], isMetapackage: true, estimatedSizeMb: 1200, allowInstall: true, allowRemove: true },
  { packageName: 'kali-tools-exploitation', name: 'Kali Exploitation Tools', binary: 'searchsploit', category: 'Kali Metapackages', description: 'Exploit research & validation frameworks metapackage', versionArgs: ['-h'], isMetapackage: true, estimatedSizeMb: 1600, allowInstall: true, allowRemove: true },
  { packageName: 'kali-tools-wireless', name: 'Kali Wireless Tools', binary: 'aircrack-ng', category: 'Kali Metapackages', description: 'Wireless auditing metapackage (hardware NIC required)', versionArgs: ['--help'], isMetapackage: true, estimatedSizeMb: 950, allowInstall: false, allowRemove: true, requiresWirelessNic: true, capabilityNote: 'Requires physical nl80211 wireless adapter (unavailable in gVisor sandbox).' },
];

export const KALI_TOOL_CATALOG: KaliToolSpec[] = KALI_PACKAGE_CATALOG
  .filter((p) => !p.isMetapackage && !p.licenseRequired && !p.requiresWirelessNic)
  .map((p) => ({
    tool: p.name,
    binary: p.binary,
    packageName: p.packageName,
    category: p.category,
    versionArgs: p.versionArgs,
    allowInstall: p.allowInstall,
  }));

export const INSTALLABLE_KALI_PACKAGES = new Set(
  KALI_PACKAGE_CATALOG.filter((t) => t.allowInstall).map((t) => t.packageName)
);

export const PROTECTED_KALI_PACKAGES = new Set([
  'bash',
  'python3',
  'ca-certificates',
  'locales',
  'xfce4',
  'xfce4-terminal',
  'xfce4-settings',
  'dbus-x11',
  'tigervnc-standalone-server',
  'tigervnc-common',
  'tigervnc-tools',
  'xclip',
  'xdotool',
  'autocutsel',
  'firefox-esr',
]);

function getKaliPackagesStatePath(): string {
  return path.resolve(getAwmProjectRoot(), 'data', 'kali-packages.json');
}

interface KaliPackageManifestFile {
  updatedAt: string;
  policy: KaliInstallPolicy;
  packages: string[];
}

export function readKaliPackagesManifest(): KaliPackageManifestFile {
  try {
    const raw = fs.readFileSync(getKaliPackagesStatePath(), 'utf8');
    const parsed = JSON.parse(raw) as { updatedAt?: string; policy?: unknown; packages?: unknown };
    const packages = Array.isArray(parsed?.packages)
      ? parsed.packages.filter((p): p is string => typeof p === 'string' && /^[a-z0-9][a-z0-9+.-]+$/.test(p))
      : [];
    const policy: KaliInstallPolicy = parsed?.policy === 'auto_core' ? 'auto_core' : 'on_demand';
    return {
      updatedAt: typeof parsed?.updatedAt === 'string' ? parsed.updatedAt : new Date().toISOString(),
      policy,
      packages,
    };
  } catch {
    return { updatedAt: new Date().toISOString(), policy: 'on_demand', packages: [] };
  }
}

export function getPersistedKaliPackages(): string[] {
  return readKaliPackagesManifest().packages;
}

export function getKaliInstallPolicy(): KaliInstallPolicy {
  return readKaliPackagesManifest().policy;
}

function writeKaliPackagesManifest(next: KaliPackageManifestFile) {
  const statePath = getKaliPackagesStatePath();
  const dir = path.dirname(statePath);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(
    statePath,
    JSON.stringify(
      {
        updatedAt: next.updatedAt,
        policy: next.policy,
        packages: Array.from(new Set(next.packages)).sort(),
      },
      null,
      2
    ),
    'utf8'
  );
}

export function recordPersistedKaliPackage(pkgName: string) {
  const manifest = readKaliPackagesManifest();
  manifest.packages.push(pkgName);
  manifest.updatedAt = new Date().toISOString();
  writeKaliPackagesManifest(manifest);
}

export function removePersistedKaliPackage(pkgName: string) {
  const manifest = readKaliPackagesManifest();
  manifest.packages = manifest.packages.filter((p) => p !== pkgName);
  manifest.updatedAt = new Date().toISOString();
  writeKaliPackagesManifest(manifest);
}

export function setKaliPackagePolicy(policy: KaliInstallPolicy): KaliPackageManifestFile {
  const manifest = readKaliPackagesManifest();
  manifest.policy = policy;
  manifest.updatedAt = new Date().toISOString();
  writeKaliPackagesManifest(manifest);
  return readKaliPackagesManifest();
}

export function getPersistentKaliHomeDir(): string {
  const dir = path.resolve(getAwmProjectRoot(), 'data', 'kali-home');
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
  return dir;
}

const PTY_BRIDGE_SCRIPT = `#!/usr/bin/env python3
import base64
import fcntl
import json
import os
import pty
import select
import signal
import struct
import sys
import termios

def set_winsize(fd, rows, cols):
    try:
        winsize = struct.pack("HHHH", rows, cols, 0, 0)
        fcntl.ioctl(fd, termios.TIOCSWINSZ, winsize)
    except Exception:
        pass

def emit(obj):
    sys.stdout.write(json.dumps(obj) + "\\n")
    sys.stdout.flush()

def main():
    cols = int(sys.argv[1]) if len(sys.argv) > 1 else 120
    rows = int(sys.argv[2]) if len(sys.argv) > 2 else 34
    cwd = sys.argv[3] if len(sys.argv) > 3 else "/workspace"

    master_fd, slave_fd = pty.openpty()
    set_winsize(master_fd, rows, cols)

    pid = os.fork()
    if pid == 0:
        os.close(master_fd)
        os.setsid()
        try:
            fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)
        except Exception:
            pass
        os.dup2(slave_fd, 0)
        os.dup2(slave_fd, 1)
        os.dup2(slave_fd, 2)
        if slave_fd > 2:
            os.close(slave_fd)
        try:
            os.chdir(cwd)
        except Exception:
            os.chdir("/home/awmkali")
        env = dict(os.environ)
        env["PS1"] = "\\\\[\\\\e[1;36m\\\\]awmkali@kali\\\\[\\\\e[0m\\\\]:\\\\[\\\\e[1;34m\\\\]\\\\w\\\\[\\\\e[0m\\\\]$ "
        os.execv("/bin/bash", ["/bin/bash", "--norc", "-i"])
        sys.exit(1)

    os.close(slave_fd)
    set_winsize(master_fd, rows, cols)

    stdin_fd = sys.stdin.fileno()
    fl = fcntl.fcntl(stdin_fd, fcntl.F_GETFL)
    fcntl.fcntl(stdin_fd, fcntl.F_SETFL, fl | os.O_NONBLOCK)

    stdin_buf = b""
    alive = True
    while alive:
        rlist, _, _ = select.select([stdin_fd, master_fd], [], [], 0.25)
        if stdin_fd in rlist:
            try:
                chunk = os.read(stdin_fd, 4096)
                if not chunk:
                    alive = False
                else:
                    stdin_buf += chunk
                    while b"\\n" in stdin_buf:
                        line, stdin_buf = stdin_buf.split(b"\\n", 1)
                        line_str = line.decode("utf-8", errors="ignore").strip()
                        if not line_str:
                            continue
                        try:
                            msg = json.loads(line_str)
                            mtype = msg.get("type")
                            if mtype == "input":
                                data = msg.get("data", "").encode("utf-8", errors="ignore")
                                if data:
                                    os.write(master_fd, data)
                            elif mtype == "signal":
                                sig_name = msg.get("sig", "SIGINT")
                                sig = signal.SIGTERM if sig_name == "SIGTERM" else signal.SIGINT
                                try:
                                    os.killpg(os.getpgid(pid), sig)
                                except Exception:
                                    try:
                                        os.kill(pid, sig)
                                    except Exception:
                                        pass
                            elif mtype == "resize":
                                r = max(10, min(120, int(msg.get("rows", 34))))
                                c = max(40, min(300, int(msg.get("cols", 120))))
                                set_winsize(master_fd, r, c)
                                try:
                                    os.killpg(os.getpgid(pid), signal.SIGWINCH)
                                except Exception:
                                    pass
                        except Exception:
                            pass
            except BlockingIOError:
                pass
            except OSError:
                alive = False

        if master_fd in rlist:
            try:
                out = os.read(master_fd, 8192)
                if not out:
                    alive = False
                else:
                    emit({"type": "output", "b64": base64.b64encode(out).decode("ascii")})
            except OSError:
                alive = False

        try:
            wpid, status = os.waitpid(pid, os.WNOHANG)
            if wpid == pid:
                code = os.waitstatus_to_exitcode(status) if hasattr(os, "waitstatus_to_exitcode") else (status >> 8)
                emit({"type": "exit", "code": code})
                alive = False
        except ChildProcessError:
            alive = False

    try:
        os.close(master_fd)
    except Exception:
        pass

if __name__ == "__main__":
    main()
`;

interface ActiveKaliProcess {
  execId: string;
  child: ChildProcess;
  cancelled: boolean;
  timer: NodeJS.Timeout;
}

export interface ActiveKaliPty {
  sessionId: string;
  engagementId: string;
  organizationId: string;
  departmentId: string | null;
  child: ChildProcess;
  pid: number | null;
  cwd: string;
  status: 'running' | 'closed';
  exitCode: number | null;
  scrollback: string;
  history: string[];
  lineBuffer: string;
  emitter: EventEmitter;
  createdBy: string;
  createdAt: string;
  lastActivityAt: string;
}

declare global {
  var __awmKaliProcesses: Map<string, ActiveKaliProcess> | undefined;
  var __awmKaliPtySessions: Map<string, ActiveKaliPty> | undefined;
  var __awmKaliAdminStopped: boolean | undefined;
  var __awmKaliBootstrapPromise: Promise<{ ok: boolean; exitCode: number | null; output: string }> | undefined;
  var __awmKaliInstallingPkgs: Set<string> | undefined;
  var __awmKaliFailedPkgs: Map<string, string> | undefined;
}

function getInstallingPkgSet(): Set<string> {
  if (!globalThis.__awmKaliInstallingPkgs) {
    globalThis.__awmKaliInstallingPkgs = new Set();
  }
  return globalThis.__awmKaliInstallingPkgs;
}

function getFailedPkgMap(): Map<string, string> {
  if (!globalThis.__awmKaliFailedPkgs) {
    globalThis.__awmKaliFailedPkgs = new Map();
  }
  return globalThis.__awmKaliFailedPkgs;
}

function getKaliProcMap(): Map<string, ActiveKaliProcess> {
  if (!globalThis.__awmKaliProcesses) {
    globalThis.__awmKaliProcesses = new Map();
  }
  return globalThis.__awmKaliProcesses;
}

function getKaliPtyMap(): Map<string, ActiveKaliPty> {
  if (!globalThis.__awmKaliPtySessions) {
    globalThis.__awmKaliPtySessions = new Map();
  }
  return globalThis.__awmKaliPtySessions;
}

export function isKaliAdminStopped(): boolean {
  return Boolean(globalThis.__awmKaliAdminStopped);
}

function writeRuntimeLog(runtimeId: string, action: string, status: 'success' | 'failed' | 'info', output: string, actor: string) {
  try {
    const db = getDb();
    db.prepare(`
      INSERT INTO runtime_logs (id, runtime_id, action, status, output, created_by, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run(crypto.randomUUID(), runtimeId, action, status, output.slice(0, 64000), actor, new Date().toISOString());
  } catch {
    // ignore before v5 migration
  }
}

export function getRecentKaliLogs(limit = 20): Array<{ id: string; action: string; status: string; output: string; created_by: string; created_at: string }> {
  try {
    const db = getDb();
    return db
      .prepare("SELECT id, action, status, output, created_by, created_at FROM runtime_logs WHERE runtime_id = 'runtime-awm-kali' ORDER BY created_at DESC LIMIT ?")
      .all(limit) as Array<{ id: string; action: string; status: string; output: string; created_by: string; created_at: string }>;
  } catch {
    return [];
  }
}

function isMountActive(mountPath: string): boolean {
  try {
    const mounts = fs.readFileSync('/proc/mounts', 'utf8');
    return mounts.split(/\r?\n/).some((line) => line.split(/\s+/)[1] === mountPath);
  } catch {
    return false;
  }
}

export function ensureKaliEnvironment(): {
  ok: boolean;
  rootfsExists: boolean;
  distro: string;
  mounts: { proc: boolean; dev: boolean; pts: boolean; workspace: boolean; home: boolean };
  error?: string;
} {
  const rootfsExists = fs.existsSync(path.join(KALI_ROOTFS, 'etc/os-release'));
  if (!rootfsExists) {
    return {
      ok: false,
      rootfsExists: false,
      distro: 'Not Installed',
      mounts: { proc: false, dev: false, pts: false, workspace: false, home: false },
      error: `Kali rootfs missing at ${KALI_ROOTFS}`,
    };
  }

  const hostWorkspaces = path.resolve(getAwmProjectRoot(), 'data', 'workspaces');
  if (!fs.existsSync(hostWorkspaces)) {
    fs.mkdirSync(hostWorkspaces, { recursive: true });
  }

  const hostPersistentHome = getPersistentKaliHomeDir();
  const chrootHomeTarget = path.join(KALI_ROOTFS, 'home', KALI_USER);
  if (!fs.existsSync(chrootHomeTarget)) {
    fs.mkdirSync(chrootHomeTarget, { recursive: true });
  }
  if (!isMountActive(chrootHomeTarget) && fs.readdirSync(hostPersistentHome).length === 0) {
    try {
      const existingEntries = fs.readdirSync(chrootHomeTarget);
      if (existingEntries.length > 0) {
        fs.cpSync(chrootHomeTarget, hostPersistentHome, { recursive: true, force: false });
      }
    } catch {
      // ignore
    }
  }

  try {
    spawnSync('chown', ['-R', `${KALI_UID}:${KALI_GID}`, hostWorkspaces], { timeout: 3000 });
    spawnSync('chown', ['-R', `${KALI_UID}:${KALI_GID}`, hostPersistentHome], { timeout: 3000 });
  } catch {
    // ignore
  }

  const mountTargets: Array<{ target: string; check: string; cmd: string[] }> = [
    { target: path.join(KALI_ROOTFS, 'proc'), check: 'proc', cmd: ['-t', 'proc', 'proc', path.join(KALI_ROOTFS, 'proc')] },
    { target: path.join(KALI_ROOTFS, 'dev'), check: 'dev', cmd: ['--bind', '/dev', path.join(KALI_ROOTFS, 'dev')] },
    { target: path.join(KALI_ROOTFS, 'dev/pts'), check: 'pts', cmd: ['--bind', '/dev/pts', path.join(KALI_ROOTFS, 'dev/pts')] },
    { target: path.join(KALI_ROOTFS, 'workspace'), check: 'workspace', cmd: ['--bind', hostWorkspaces, path.join(KALI_ROOTFS, 'workspace')] },
    { target: chrootHomeTarget, check: 'home', cmd: ['--bind', hostPersistentHome, chrootHomeTarget] },
  ];

  for (const m of mountTargets) {
    if (!fs.existsSync(m.target)) {
      fs.mkdirSync(m.target, { recursive: true });
    }
    if (!isMountActive(m.target)) {
      spawnSync('mount', m.cmd, { timeout: 3000 });
    }
  }

  const chrootX11 = path.join(KALI_ROOTFS, 'tmp', '.X11-unix');
  try {
    if (!fs.existsSync(chrootX11)) fs.mkdirSync(chrootX11, { recursive: true });
    fs.chmodSync(path.join(KALI_ROOTFS, 'tmp'), 0o1777);
    fs.chmodSync(chrootX11, 0o1777);
  } catch {
    // ignore
  }

  try {
    const desktopDir = path.join(hostPersistentHome, 'Desktop');
    if (!fs.existsSync(desktopDir)) fs.mkdirSync(desktopDir, { recursive: true });
    const shortcuts: Array<{ file: string; content: string }> = [
      {
        file: 'AWM-Kali-Terminal.desktop',
        content: `[Desktop Entry]\nVersion=1.0\nType=Application\nName=AWM Kali Terminal\nComment=Launch XFCE Terminal inside /workspace\nExec=xfce4-terminal --working-directory=/workspace\nIcon=utilities-terminal\nTerminal=false\nCategories=System;TerminalEmulator;\n`,
      },
      {
        file: 'AWM-Firefox-ESR.desktop',
        content: `[Desktop Entry]\nVersion=1.0\nType=Application\nName=Firefox ESR\nComment=Web Application Security Browser\nExec=firefox-esr\nIcon=firefox-esr\nTerminal=false\nCategories=Network;WebBrowser;\n`,
      },
      {
        file: 'AWM-Workspace-Files.desktop',
        content: `[Desktop Entry]\nVersion=1.0\nType=Application\nName=AWM Engagement Workspace\nComment=Browse /workspace and /home/awmkali\nExec=thunar /workspace\nIcon=system-file-manager\nTerminal=false\nCategories=System;FileManager;\n`,
      },
    ];
    for (const sc of shortcuts) {
      const target = path.join(desktopDir, sc.file);
      if (!fs.existsSync(target)) {
        fs.writeFileSync(target, sc.content, { mode: 0o755 });
      }
    }
    const bashrc = path.join(hostPersistentHome, '.bashrc');
    if (!fs.existsSync(bashrc)) {
      fs.writeFileSync(
        bashrc,
        'export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"\nexport PS1="\\[\\e[1;36m\\]awmkali@kali\\[\\e[0m\\]:\\[\\e[1;34m\\]\\w\\[\\e[0m\\]$ "\n',
        'utf8'
      );
    }
    spawnSync('chown', ['-R', `${KALI_UID}:${KALI_GID}`, desktopDir], { timeout: 2000 });
  } catch {
    // ignore
  }

  const bridgeHostPath = path.join(KALI_ROOTFS, PTY_BRIDGE_IN_CHROOT);
  const bridgeDir = path.dirname(bridgeHostPath);
  if (!fs.existsSync(bridgeDir)) fs.mkdirSync(bridgeDir, { recursive: true });
  if (!fs.existsSync(bridgeHostPath) || fs.readFileSync(bridgeHostPath, 'utf8') !== PTY_BRIDGE_SCRIPT) {
    fs.writeFileSync(bridgeHostPath, PTY_BRIDGE_SCRIPT, { mode: 0o755 });
  }

  try {
    const hostResolv = fs.readFileSync('/etc/resolv.conf', 'utf8');
    const chrootResolv = path.join(KALI_ROOTFS, 'etc/resolv.conf');
    if (!fs.existsSync(chrootResolv) || fs.readFileSync(chrootResolv, 'utf8') !== hostResolv) {
      fs.writeFileSync(chrootResolv, hostResolv, 'utf8');
    }
  } catch {
    // ignore
  }

  const osRelease = fs.readFileSync(path.join(KALI_ROOTFS, 'etc/os-release'), 'utf8');
  const prettyMatch = /^PRETTY_NAME="([^"]+)"/m.exec(osRelease);
  const verMatch = /^VERSION_ID="([^"]+)"/m.exec(osRelease);
  const distro = `${prettyMatch?.[1] || 'Kali GNU/Linux Rolling'}${verMatch?.[1] ? ` ${verMatch[1]}` : ''}`;

  const mounts = {
    proc: isMountActive(path.join(KALI_ROOTFS, 'proc')),
    dev: isMountActive(path.join(KALI_ROOTFS, 'dev')),
    pts: isMountActive(path.join(KALI_ROOTFS, 'dev/pts')),
    workspace: isMountActive(path.join(KALI_ROOTFS, 'workspace')),
    home: isMountActive(chrootHomeTarget),
  };

  return {
    ok: mounts.proc && mounts.dev && mounts.pts && mounts.workspace && mounts.home,
    rootfsExists: true,
    distro,
    mounts,
  };
}

export function buildKaliEnvArgs(engagementId = 'engagement-local-lab'): string[] {
  const chrootEngDir = path.posix.join(KALI_WORKSPACE_MOUNT, engagementId.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 64) || 'default');
  return [
    '-i',
    `HOME=${KALI_HOME}`,
    `USER=${KALI_USER}`,
    `LOGNAME=${KALI_USER}`,
    'TERM=xterm-256color',
    'LC_ALL=C.UTF-8',
    'LANG=C.UTF-8',
    'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
    `AWM_WORKSPACE=${chrootEngDir}`,
    'TMPDIR=/tmp',
  ];
}

function buildChrootNonRootSpawnArgs(binaryAndArgs: string[], engagementId?: string): string[] {
  return [
    KALI_ROOTFS,
    '/usr/bin/setpriv',
    `--reuid=${KALI_UID}`,
    `--regid=${KALI_GID}`,
    '--init-groups',
    '/usr/bin/env',
    ...buildKaliEnvArgs(engagementId),
    ...binaryAndArgs,
  ];
}

function execKaliProbeCapture(binary: string, args: string[], timeoutMs = 3500): Promise<{ code: number | null; out: string }> {
  return new Promise((resolve) => {
    let stdout = '';
    let stderr = '';
    let settled = false;
    try {
      const child = spawn('chroot', buildChrootNonRootSpawnArgs([binary, ...args]), {
        shell: false,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          try {
            child.kill('SIGKILL');
          } catch {
            // ignore
          }
          resolve({ code: null, out: (stdout || stderr).trim() });
        }
      }, timeoutMs);
      child.stdout?.on('data', (c: Buffer) => {
        if (stdout.length < 4096) stdout += c.toString('utf8');
      });
      child.stderr?.on('data', (c: Buffer) => {
        if (stderr.length < 4096) stderr += c.toString('utf8');
      });
      child.on('error', () => {
        clearTimeout(timer);
        if (!settled) {
          settled = true;
          resolve({ code: -1, out: '' });
        }
      });
      child.on('close', (code) => {
        clearTimeout(timer);
        if (!settled) {
          settled = true;
          resolve({ code, out: (stdout || stderr).trim() });
        }
      });
    } catch {
      resolve({ code: -1, out: '' });
    }
  });
}

function hasWirelessInterface(): boolean {
  try {
    const entries = fs.readdirSync('/sys/class/net');
    return entries.some((iface) => fs.existsSync(`/sys/class/net/${iface}/wireless`));
  } catch {
    return false;
  }
}

export function getKaliDiskStats(): { diskFreeMb: number; diskTotalMb: number; diskPath: string } {
  const probePath = fs.existsSync(KALI_ROOTFS) ? KALI_ROOTFS : getAwmProjectRoot();
  try {
    const st = fs.statfsSync(probePath);
    const diskFreeMb = Math.round((Number(st.bavail) * Number(st.bsize)) / (1024 * 1024));
    const diskTotalMb = Math.round((Number(st.blocks) * Number(st.bsize)) / (1024 * 1024));
    return { diskFreeMb, diskTotalMb, diskPath: probePath };
  } catch {
    return { diskFreeMb: 0, diskTotalMb: 0, diskPath: probePath };
  }
}

async function execBatchedChrootProbe(checkUpdates: boolean): Promise<{
  dpkgMap: Map<string, { installed: boolean; version: string | null }>;
  binMap: Map<string, string>;
  upgradableMap: Map<string, string>;
}> {
  const dpkgMap = new Map<string, { installed: boolean; version: string | null }>();
  const binMap = new Map<string, string>();
  const upgradableMap = new Map<string, string>();

  const pkgNames = KALI_PACKAGE_CATALOG.filter((p) => !p.licenseRequired).map((p) => p.packageName);
  const binNames = Array.from(new Set(KALI_PACKAGE_CATALOG.map((p) => p.binary)));

  const scriptParts = [
    'echo "===DPKG==="',
    `dpkg-query -W -f='\${Package}\\t\${Status}\\t\${Version}\\n' ${pkgNames.join(' ')} 2>/dev/null || true`,
    'echo "===WHICH==="',
    `for b in ${binNames.join(' ')}; do p=$(command -v "$b" 2>/dev/null || true); echo "$b\\t$p"; done`,
  ];
  if (checkUpdates) {
    scriptParts.push('echo "===UPDATES==="');
    scriptParts.push('apt-get update -qq >/dev/null 2>&1 || true');
    scriptParts.push('apt list --upgradable 2>/dev/null || true');
  }

  const res = await execKaliProbeCapture('/bin/bash', ['-c', scriptParts.join('\n')], checkUpdates ? 25_000 : 5_000);
  let section: 'none' | 'dpkg' | 'which' | 'updates' = 'none';
  for (const rawLine of res.out.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    if (line === '===DPKG===') {
      section = 'dpkg';
      continue;
    }
    if (line === '===WHICH===') {
      section = 'which';
      continue;
    }
    if (line === '===UPDATES===') {
      section = 'updates';
      continue;
    }

    if (section === 'dpkg') {
      const [pkg, status, ver] = line.split('\t');
      if (pkg) {
        const ok = Boolean(status && status.includes('install ok installed'));
        dpkgMap.set(pkg, { installed: ok, version: ok ? (ver || 'installed') : null });
      }
    } else if (section === 'which') {
      const [bin, p] = line.split('\t');
      if (bin && p) binMap.set(bin, p.trim());
    } else if (section === 'updates') {
      // Example: nmap/kali-rolling 7.95+dfsg-2 amd64 [upgradable from: 7.94+git20230807.3be01efb1+dfsg-4]
      const m = /^([a-z0-9+.-]+)\/[^\s]+\s+([^\s]+)\s+.*\[upgradable from:/i.exec(line);
      if (m) {
        upgradableMap.set(m[1], m[2]);
      }
    }
  }

  return { dpkgMap, binMap, upgradableMap };
}

export async function probeKaliPackages(options: { checkUpdates?: boolean } = {}): Promise<KaliPackageCatalogItem[]> {
  const envCheck = ensureKaliEnvironment();
  const wifiPresent = hasWirelessInterface();
  const installing = getInstallingPkgSet();
  const failedMap = getFailedPkgMap();

  if (!envCheck.rootfsExists) {
    return KALI_PACKAGE_CATALOG.map((spec) => ({
      packageName: spec.packageName,
      name: spec.name,
      binary: spec.binary,
      category: spec.category,
      description: spec.description,
      isMetapackage: Boolean(spec.isMetapackage),
      estimatedSizeMb: spec.estimatedSizeMb,
      status: spec.licenseRequired
        ? 'LICENSE REQUIRED'
        : spec.requiresWirelessNic && !wifiPresent
          ? 'BLOCKED BY HOST CAPABILITY'
          : spec.unsupportedInContainer
            ? 'NOT SUPPORTED'
            : 'AVAILABLE TO INSTALL',
      installedVersion: null,
      candidateVersion: null,
      path: null,
      allowInstall: spec.allowInstall,
      allowRemove: spec.allowRemove,
      capabilityNote: spec.capabilityNote || 'Kali rootfs not initialized yet',
      lastError: failedMap.get(spec.packageName) || null,
    }));
  }

  const { dpkgMap, binMap, upgradableMap } = await execBatchedChrootProbe(Boolean(options.checkUpdates));

  return KALI_PACKAGE_CATALOG.map((spec): KaliPackageCatalogItem => {
    const dpkg = dpkgMap.get(spec.packageName);
    const binPath = binMap.get(spec.binary) || null;
    const candidate = upgradableMap.get(spec.packageName) || null;
    const isInstalled = Boolean(dpkg?.installed || (!spec.isMetapackage && !spec.licenseRequired && binPath));
    const failMsg = failedMap.get(spec.packageName) || null;

    let status: KaliPackageStatus;
    if (installing.has(spec.packageName)) {
      status = 'INSTALLING';
    } else if (spec.licenseRequired) {
      status = 'LICENSE REQUIRED';
    } else if (spec.unsupportedInContainer) {
      status = 'NOT SUPPORTED';
    } else if (spec.requiresWirelessNic && !wifiPresent && !isInstalled) {
      status = 'BLOCKED BY HOST CAPABILITY';
    } else if (isInstalled && candidate) {
      status = 'UPDATE AVAILABLE';
    } else if (isInstalled) {
      status = 'INSTALLED';
    } else if (failMsg) {
      status = 'FAILED';
    } else {
      status = 'AVAILABLE TO INSTALL';
    }

    return {
      packageName: spec.packageName,
      name: spec.name,
      binary: spec.binary,
      category: spec.category,
      description: spec.description,
      isMetapackage: Boolean(spec.isMetapackage),
      estimatedSizeMb: spec.estimatedSizeMb,
      status,
      installedVersion: isInstalled ? (dpkg?.version || 'installed') : null,
      candidateVersion: candidate,
      path: binPath,
      allowInstall: spec.allowInstall && !(spec.requiresWirelessNic && !wifiPresent),
      allowRemove: spec.allowRemove && isInstalled && !PROTECTED_KALI_PACKAGES.has(spec.packageName),
      capabilityNote: spec.capabilityNote,
      lastError: failMsg,
    };
  });
}

export async function probeKaliTools(): Promise<ToolCapabilityInfo[]> {
  const packages = await probeKaliPackages({ checkUpdates: false });
  return packages
    .filter((p) => !p.isMetapackage && p.status !== 'LICENSE REQUIRED')
    .map((p): ToolCapabilityInfo => ({
      tool: p.name,
      binary: p.binary,
      category: p.category,
      installed: p.status === 'INSTALLED' || p.status === 'UPDATE AVAILABLE',
      path: p.path,
      version: p.installedVersion,
      note:
        p.status === 'INSTALLED' || p.status === 'UPDATE AVAILABLE'
          ? `pkg:${p.packageName}`
          : p.capabilityNote || `Optional Kali package "${p.packageName}" (${p.status})`,
    }));
}

export interface ManagedKaliTelemetry {
  runtimeId: 'runtime-awm-kali';
  status: RuntimeStatus;
  distro: string;
  arch: string;
  kernel: string;
  rootfsPath: string;
  isolationMode: string;
  nonRootUser: string;
  workspaceMount: string;
  homeMount: string;
  mounts: { proc: boolean; dev: boolean; pts: boolean; workspace: boolean; home: boolean };
  persistedPackages: string[];
  installPolicy: KaliInstallPolicy;
  diskFreeMb: number;
  diskTotalMb: number;
  cpuCores: number;
  totalMemMb: number;
  freeMemMb: number;
  loadAvg1m: number;
  activePtyCount: number;
  activeJobCount: number;
  installedCount: number;
  totalCatalogCount: number;
  limitations: string[];
  logs: Array<{ id: string; action: string; status: string; output: string; created_by: string; created_at: string }>;
}

export async function refreshManagedKaliRuntime(options: { checkUpdates?: boolean } = {}): Promise<
  ExecutionRuntimeRecord & { tools: ToolCapabilityInfo[]; packages: KaliPackageCatalogItem[]; telemetry: ManagedKaliTelemetry }
> {
  const db = getDb();
  const envState = ensureKaliEnvironment();
  const stopped = isKaliAdminStopped();
  const existingRow = db
    .prepare("SELECT installed_tools_json FROM execution_runtimes WHERE id = 'runtime-awm-kali'")
    .get() as { installed_tools_json: string } | undefined;
  let cachedTools: ToolCapabilityInfo[] = [];
  try {
    cachedTools = JSON.parse(existingRow?.installed_tools_json || '[]') as ToolCapabilityInfo[];
  } catch {
    cachedTools = [];
  }

  const packages = stopped ? await probeKaliPackages({ checkUpdates: false }) : await probeKaliPackages({ checkUpdates: Boolean(options.checkUpdates) });
  const tools = stopped
    ? cachedTools
    : envState.rootfsExists
      ? packages
          .filter((p) => !p.isMetapackage && p.status !== 'LICENSE REQUIRED')
          .map((p): ToolCapabilityInfo => ({
            tool: p.name,
            binary: p.binary,
            category: p.category,
            installed: p.status === 'INSTALLED' || p.status === 'UPDATE AVAILABLE',
            path: p.path,
            version: p.installedVersion,
            note:
              p.status === 'INSTALLED' || p.status === 'UPDATE AVAILABLE'
                ? `pkg:${p.packageName}`
                : p.capabilityNote || `Optional Kali package "${p.packageName}" (${p.status})`,
          }))
      : [];
  const now = new Date().toISOString();

  const cpuCores = os.cpus().length;
  const totalMemMb = Math.round(os.totalmem() / (1024 * 1024));
  const freeMemMb = Math.round(os.freemem() / (1024 * 1024));
  const loadAvg1m = Math.round(os.loadavg()[0] * 100) / 100;
  const disk = getKaliDiskStats();

  let status: RuntimeStatus = 'OPERATIONAL';
  let lastError: string | null = null;

  if (stopped) {
    status = 'STOPPED';
    lastError = 'Stopped by platform operator via Runtime Manager';
  } else if (!envState.rootfsExists) {
    status = 'NOT DEPLOYED';
    lastError = envState.error || 'Kali rootfs missing';
  } else if (!envState.ok) {
    status = 'DEGRADED';
    lastError = 'One or more Linux chroot mounts (/proc, /dev, /dev/pts, /workspace, /home/awmkali) inactive';
  }

  const osInfo = `${envState.distro} · ${os.arch()} · Linux ${os.release()} · UID ${KALI_UID} (${KALI_USER})`;
  db.prepare(`
    UPDATE execution_runtimes
    SET status = ?, os_info = ?, cpu_cores = ?, memory_mb = ?, workspace_root = '/workspace',
        installed_tools_json = ?, last_heartbeat_at = ?, last_error = ?
    WHERE id = 'runtime-awm-kali'
  `).run(status, osInfo, cpuCores, totalMemMb, JSON.stringify(tools), now, lastError);

  const row = db
    .prepare(
      `SELECT id, name, runtime_type, status, endpoint_url, os_info, cpu_cores, memory_mb,
              workspace_root, installed_tools_json, last_heartbeat_at, last_error, created_by, created_at
       FROM execution_runtimes WHERE id = 'runtime-awm-kali'`
    )
    .get() as ExecutionRuntimeRecord;

  const activePtyCount = Array.from(getKaliPtyMap().values()).filter((p) => p.status === 'running').length;
  const activeJobCount = getKaliProcMap().size;
  const manifest = readKaliPackagesManifest();

  const telemetry: ManagedKaliTelemetry = {
    runtimeId: 'runtime-awm-kali',
    status,
    distro: envState.distro,
    arch: os.arch(),
    kernel: os.release(),
    rootfsPath: KALI_ROOTFS,
    isolationMode: 'Linux chroot container sandbox (gVisor host kernel) · Not a hardware VM',
    nonRootUser: `${KALI_USER} (uid=${KALI_UID}, gid=${KALI_GID})`,
    workspaceMount: `/workspace -> ${path.resolve(getAwmProjectRoot(), 'data', 'workspaces')}`,
    homeMount: `/home/awmkali -> ${getPersistentKaliHomeDir()}`,
    mounts: envState.mounts,
    persistedPackages: manifest.packages,
    installPolicy: manifest.policy,
    diskFreeMb: disk.diskFreeMb,
    diskTotalMb: disk.diskTotalMb,
    cpuCores,
    totalMemMb,
    freeMemMb,
    loadAvg1m,
    activePtyCount,
    activeJobCount,
    installedCount: tools.filter((t) => t.installed).length,
    totalCatalogCount: tools.length,
    limitations: [
      'Executes inside a Linux chroot under gVisor container runtime (no systemd PID 1 init, kernel module loading, or physical nl80211 Wi-Fi monitor interfaces).',
      'Non-root user awmkali (UID 10001) cannot modify /etc or host platform database/secrets.',
      'Persistent engagement files (/workspace -> ./data/workspaces), Kali home (/home/awmkali -> ./data/kali-home), and package manifest (./data/kali-packages.json) survive container restarts.',
      `If container rootfs (${KALI_ROOTFS}) is replaced externally, bootstrap-kali.sh restores XFCE4, TigerVNC, core tools, and ./data/kali-packages.json automatically.`,
    ],
    logs: getRecentKaliLogs(20),
  };

  return { ...row, tools, packages, telemetry };
}

export async function bootstrapManagedKaliRootfs(actor: string): Promise<{ ok: boolean; exitCode: number | null; output: string }> {
  if (globalThis.__awmKaliBootstrapPromise) {
    return globalThis.__awmKaliBootstrapPromise;
  }

  const scriptPath = path.resolve(getAwmProjectRoot(), 'scripts', 'bootstrap-kali.sh');
  if (!fs.existsSync(scriptPath)) {
    const errOut = `Kali bootstrap script missing at ${scriptPath}`;
    writeRuntimeLog('runtime-awm-kali', 'KALI_BOOTSTRAP', 'failed', errOut, actor);
    return { ok: false, exitCode: -1, output: errOut };
  }

  globalThis.__awmKaliBootstrapPromise = new Promise<{ ok: boolean; exitCode: number | null; output: string }>((resolve) => {
    let out = '';
    const child = spawn('bash', [scriptPath], {
      cwd: getAwmProjectRoot(),
      shell: false,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const timer = setTimeout(() => {
      try {
        child.kill('SIGTERM');
      } catch {
        // ignore
      }
    }, 300_000);
    child.stdout?.on('data', (c: Buffer) => {
      if (out.length < 64000) out += c.toString('utf8');
    });
    child.stderr?.on('data', (c: Buffer) => {
      if (out.length < 64000) out += c.toString('utf8');
    });
    child.on('error', (err) => {
      clearTimeout(timer);
      const result = { ok: false, exitCode: -1, output: `${out}\n${err.message}`.trim() };
      writeRuntimeLog('runtime-awm-kali', 'KALI_BOOTSTRAP', 'failed', result.output, actor);
      globalThis.__awmKaliBootstrapPromise = undefined;
      resolve(result);
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      const ok = code === 0 && fs.existsSync(path.join(KALI_ROOTFS, 'etc/os-release'));
      const result = { ok, exitCode: code, output: out.trim() };
      writeRuntimeLog('runtime-awm-kali', 'KALI_BOOTSTRAP', ok ? 'success' : 'failed', result.output, actor);
      globalThis.__awmKaliBootstrapPromise = undefined;
      resolve(result);
    });
  });

  return globalThis.__awmKaliBootstrapPromise;
}

export async function startManagedKaliRuntime(actor: string) {
  globalThis.__awmKaliAdminStopped = false;
  let envState = ensureKaliEnvironment();
  if (!envState.rootfsExists) {
    await bootstrapManagedKaliRootfs(actor);
    envState = ensureKaliEnvironment();
  }
  writeRuntimeLog(
    'runtime-awm-kali',
    'RUNTIME_START',
    envState.ok ? 'success' : 'failed',
    `Start requested by ${actor}. Mounts: ${JSON.stringify(envState.mounts)} Distro: ${envState.distro}`,
    actor
  );
  return refreshManagedKaliRuntime();
}

export async function stopManagedKaliRuntime(actor: string) {
  globalThis.__awmStopDesktopHook?.(actor).catch(() => {});
  globalThis.__awmKaliAdminStopped = true;
  // Terminate active one-shot Kali processes
  for (const [execId, proc] of getKaliProcMap().entries()) {
    proc.cancelled = true;
    clearTimeout(proc.timer);
    try {
      proc.child.kill('SIGTERM');
    } catch {
      // ignore
    }
    getKaliProcMap().delete(execId);
  }
  // Terminate active Kali PTY sessions
  for (const [sid, ptySess] of getKaliPtyMap().entries()) {
    if (ptySess.status === 'running') {
      try {
        ptySess.child.kill('SIGTERM');
      } catch {
        // ignore
      }
      ptySess.status = 'closed';
      ptySess.emitter.emit('exit', -1);
    }
    getKaliPtyMap().delete(sid);
  }
  writeRuntimeLog('runtime-awm-kali', 'RUNTIME_STOP', 'info', `Stopped active PTY/jobs and disabled Kali runtime by ${actor}.`, actor);
  return refreshManagedKaliRuntime();
}

export async function restartManagedKaliRuntime(actor: string) {
  await stopManagedKaliRuntime(actor);
  return startManagedKaliRuntime(actor);
}

async function runAptChrootCommand(command: string, timeoutMs = 240_000): Promise<{ exitCode: number | null; output: string }> {
  return new Promise((resolve) => {
    let out = '';
    const child = spawn(
      'chroot',
      [
        KALI_ROOTFS,
        '/usr/bin/env',
        'DEBIAN_FRONTEND=noninteractive',
        'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
        'LC_ALL=C.UTF-8',
        '/bin/bash',
        '-c',
        command,
      ],
      { shell: false, stdio: ['ignore', 'pipe', 'pipe'] }
    );
    const timer = setTimeout(() => {
      try {
        child.kill('SIGKILL');
      } catch {
        // ignore
      }
    }, timeoutMs);
    child.stdout?.on('data', (c: Buffer) => {
      if (out.length < 64000) out += c.toString('utf8');
    });
    child.stderr?.on('data', (c: Buffer) => {
      if (out.length < 64000) out += c.toString('utf8');
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      resolve({ exitCode: code, output: out });
    });
    child.on('error', (err) => {
      clearTimeout(timer);
      resolve({ exitCode: -1, output: err.message });
    });
  });
}

export async function installOrUpdateKaliPackage(
  packageName: string,
  actor: string,
  mode: 'install' | 'upgrade' = 'install'
): Promise<{
  ok: boolean;
  packageName: string;
  exitCode: number | null;
  output: string;
}> {
  const pkg = packageName.trim();
  const spec = KALI_PACKAGE_CATALOG.find((p) => p.packageName === pkg);
  if (!spec || !spec.allowInstall) {
    throw new Error(`Package "${pkg}" is not eligible for automated APT installation.`);
  }
  if (spec.requiresWirelessNic && !hasWirelessInterface()) {
    throw new Error(`Package "${pkg}" requires physical wireless NIC hardware not available in this container.`);
  }
  if (isKaliAdminStopped()) {
    throw new Error('AWM Managed Kali Linux runtime is currently STOPPED. Start the runtime before installing tools.');
  }
  const envState = ensureKaliEnvironment();
  if (!envState.ok) {
    throw new Error('Kali chroot environment mounts are not healthy.');
  }

  const disk = getKaliDiskStats();
  const minRequiredMb = Math.max(350, Math.round(spec.estimatedSizeMb * 1.4));
  if (disk.diskFreeMb > 0 && disk.diskFreeMb < minRequiredMb) {
    throw new Error(
      `Insufficient disk headroom (${disk.diskFreeMb} MB free, require >= ${minRequiredMb} MB for "${pkg}").`
    );
  }

  const installing = getInstallingPkgSet();
  const failedMap = getFailedPkgMap();
  if (installing.has(pkg)) {
    throw new Error(`Package "${pkg}" installation is already in progress.`);
  }

  installing.add(pkg);
  failedMap.delete(pkg);
  try {
    const cmd =
      mode === 'upgrade'
        ? `apt-get update -qq && apt-get install -y --only-upgrade --no-install-recommends ${pkg} && apt-get clean && rm -rf /var/cache/apt/archives/*.deb /var/lib/apt/lists/*`
        : `apt-get update -qq && apt-get install -y --no-install-recommends ${pkg} && apt-get clean && rm -rf /var/cache/apt/archives/*.deb /var/lib/apt/lists/*`;
    const res = await runAptChrootCommand(cmd, spec.isMetapackage ? 420_000 : 240_000);

    if (res.exitCode === 0) {
      recordPersistedKaliPackage(pkg);
    } else {
      failedMap.set(pkg, res.output.split(/\r?\n/).filter(Boolean).slice(-3).join(' | ') || `APT exit ${res.exitCode}`);
    }

    writeRuntimeLog(
      'runtime-awm-kali',
      mode === 'upgrade' ? `APT_UPGRADE_${pkg}` : `APT_INSTALL_${pkg}`,
      res.exitCode === 0 ? 'success' : 'failed',
      res.output,
      actor
    );
    await refreshManagedKaliRuntime();
    return { ok: res.exitCode === 0, packageName: pkg, exitCode: res.exitCode, output: res.output };
  } finally {
    installing.delete(pkg);
  }
}

export async function removeKaliPackage(packageName: string, actor: string): Promise<{
  ok: boolean;
  packageName: string;
  exitCode: number | null;
  output: string;
}> {
  const pkg = packageName.trim();
  const spec = KALI_PACKAGE_CATALOG.find((p) => p.packageName === pkg);
  if (!spec || !spec.allowRemove || PROTECTED_KALI_PACKAGES.has(pkg)) {
    throw new Error(`Package "${pkg}" is protected or cannot be removed via Runtime Manager.`);
  }
  if (isKaliAdminStopped()) {
    throw new Error('AWM Managed Kali Linux runtime is currently STOPPED. Start the runtime before removing tools.');
  }
  const envState = ensureKaliEnvironment();
  if (!envState.ok) {
    throw new Error('Kali chroot environment mounts are not healthy.');
  }

  const installing = getInstallingPkgSet();
  installing.add(pkg);
  try {
    const res = await runAptChrootCommand(
      `apt-get remove -y ${pkg} && apt-get autoremove -y && apt-get clean && rm -rf /var/cache/apt/archives/*.deb /var/lib/apt/lists/*`,
      120_000
    );
    if (res.exitCode === 0) {
      removePersistedKaliPackage(pkg);
      getFailedPkgMap().delete(pkg);
    }
    writeRuntimeLog('runtime-awm-kali', `APT_REMOVE_${pkg}`, res.exitCode === 0 ? 'success' : 'failed', res.output, actor);
    await refreshManagedKaliRuntime();
    return { ok: res.exitCode === 0, packageName: pkg, exitCode: res.exitCode, output: res.output };
  } finally {
    installing.delete(pkg);
  }
}

export async function installKaliCategory(category: string, actor: string): Promise<{
  ok: boolean;
  category: string;
  installedPackages: string[];
  exitCode: number | null;
  output: string;
}> {
  if (isKaliAdminStopped()) {
    throw new Error('AWM Managed Kali Linux runtime is currently STOPPED.');
  }
  const envState = ensureKaliEnvironment();
  if (!envState.ok) {
    throw new Error('Kali chroot environment mounts are not healthy.');
  }
  const wifiPresent = hasWirelessInterface();
  const targets = KALI_PACKAGE_CATALOG.filter(
    (p) =>
      p.category === category &&
      !p.isMetapackage &&
      p.allowInstall &&
      !p.licenseRequired &&
      !(p.requiresWirelessNic && !wifiPresent)
  );
  if (targets.length === 0) {
    throw new Error(`No installable CLI/GUI packages found in category "${category}".`);
  }

  const totalEstMb = targets.reduce((sum, t) => sum + t.estimatedSizeMb, 0);
  const disk = getKaliDiskStats();
  if (disk.diskFreeMb > 0 && disk.diskFreeMb < Math.max(500, totalEstMb)) {
    throw new Error(`Insufficient disk headroom (${disk.diskFreeMb} MB free, require >= ${Math.max(500, totalEstMb)} MB).`);
  }

  const pkgList = targets.map((t) => t.packageName);
  const installing = getInstallingPkgSet();
  pkgList.forEach((p) => installing.add(p));

  try {
    const res = await runAptChrootCommand(
      `apt-get update -qq && apt-get install -y --no-install-recommends ${pkgList.join(' ')} && apt-get clean && rm -rf /var/cache/apt/archives/*.deb /var/lib/apt/lists/*`,
      420_000
    );
    if (res.exitCode === 0) {
      pkgList.forEach((p) => recordPersistedKaliPackage(p));
    }
    writeRuntimeLog(
      'runtime-awm-kali',
      `APT_CATEGORY_${category.toUpperCase().replace(/[^A-Z0-9]+/g, '_')}`,
      res.exitCode === 0 ? 'success' : 'failed',
      res.output,
      actor
    );
    await refreshManagedKaliRuntime();
    return {
      ok: res.exitCode === 0,
      category,
      installedPackages: pkgList,
      exitCode: res.exitCode,
      output: res.output,
    };
  } finally {
    pkgList.forEach((p) => installing.delete(p));
  }
}

export function translateHostPathToKali(hostOrRelativePath: string, engagementId: string): string {
  const hostWorkspaces = path.resolve(getAwmProjectRoot(), 'data', 'workspaces');
  if (hostOrRelativePath.startsWith(hostWorkspaces + path.sep)) {
    const rel = hostOrRelativePath.slice(hostWorkspaces.length + 1).replace(/\\/g, '/');
    return path.posix.join(KALI_WORKSPACE_MOUNT, rel);
  }
  if (hostOrRelativePath.startsWith('/workspace')) {
    return hostOrRelativePath;
  }
  const safeEng = engagementId.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 64) || 'default';
  return path.posix.join(KALI_WORKSPACE_MOUNT, safeEng, hostOrRelativePath.replace(/^\/+/, ''));
}

export async function startKaliOneShotCommand(params: {
  sessionId: string;
  engagementId: string;
  organizationId?: string | null;
  departmentId?: string | null;
  runtimeId: string;
  userEmail: string;
  commandLine: string;
  timeoutMs?: number;
}): Promise<TerminalExecutionRecord> {
  if (isKaliAdminStopped()) {
    throw new Error('AWM Managed Kali Linux runtime is STOPPED. Start it in Runtime Manager first.');
  }
  const envState = ensureKaliEnvironment();
  if (!envState.ok) {
    throw new Error(envState.error || 'AWM Managed Kali chroot mounts are unavailable.');
  }

  const hostEngDir = getEngagementWorkspaceRoot(params.engagementId);
  const tokens = tokenizeCommandLine(params.commandLine.trim());
  const { binary, args } = validateCommandSafety(tokens, hostEngDir);

  // Translate any host workspace paths inside args (including --flag=/path/...) to chroot /workspace paths
  const hostBase = path.resolve(getAwmProjectRoot(), 'data', 'workspaces');
  const translatedArgs = args.map((a) => {
    if (a.startsWith(hostBase + path.sep)) {
      return path.posix.join(KALI_WORKSPACE_MOUNT, a.slice(hostBase.length + 1).replace(/\\/g, '/'));
    }
    const eqIdx = a.indexOf('=');
    if (eqIdx > 0) {
      const val = a.slice(eqIdx + 1);
      if (val.startsWith(hostBase + path.sep)) {
        const chrootVal = path.posix.join(KALI_WORKSPACE_MOUNT, val.slice(hostBase.length + 1).replace(/\\/g, '/'));
        return `${a.slice(0, eqIdx + 1)}${chrootVal}`;
      }
    }
    return a;
  });

  // Verify binary inside Kali chroot
  const whichRes = await execKaliProbeCapture('/usr/bin/which', [binary], 2000);
  if (whichRes.code !== 0 || !whichRes.out) {
    throw new Error(
      `Executable "${binary}" is not installed inside AWM Managed Kali Linux. Check Runtime Manager Tool Inventory.`
    );
  }
  const resolvedBin = whichRes.out.split(/\r?\n/)[0].trim();

  const db = getDb();
  const execId = crypto.randomUUID();
  const startedAt = new Date().toISOString();
  const timeoutMs = Math.min(MAX_CMD_TIMEOUT_MS, Math.max(2000, params.timeoutMs ?? DEFAULT_CMD_TIMEOUT_MS));
  const chrootCwd = translateHostPathToKali('', params.engagementId).replace(/\/$/, '');
  const effOrgId = params.organizationId || 'org-default-enterprise';
  const effDeptId = params.departmentId ?? null;

  db.prepare(`
    INSERT INTO terminal_executions (
      id, session_id, engagement_id, organization_id, department_id, runtime_id, user_email, pid, cwd, command, args_json,
      status, exit_code, stdout_log, stderr_log, duration_ms, started_at, completed_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, 'running', NULL, '', '', NULL, ?, NULL)
  `).run(
    execId,
    params.sessionId,
    params.engagementId,
    effOrgId,
    effDeptId,
    params.runtimeId,
    params.userEmail,
    chrootCwd,
    resolvedBin,
    JSON.stringify(translatedArgs),
    startedAt
  );

  const startMs = performance.now();
  const chrootSpawnArgs = buildChrootNonRootSpawnArgs(
    ['/bin/bash', '-c', `cd "${chrootCwd}" && exec "$1" "$@"`, '_', resolvedBin, ...translatedArgs],
    params.engagementId
  );

  const child = spawn('chroot', chrootSpawnArgs, {
    shell: false,
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  if (child.pid) {
    db.prepare('UPDATE terminal_executions SET pid = ? WHERE id = ?').run(child.pid, execId);
  }

  let stdoutBuf = '';
  let stderrBuf = '';
  let flushPending = false;

  const flushLogs = () => {
    flushPending = false;
    try {
      db.prepare('UPDATE terminal_executions SET stdout_log = ?, stderr_log = ? WHERE id = ?').run(
        stdoutBuf,
        stderrBuf,
        execId
      );
    } catch {
      // ignore
    }
  };

  const scheduleFlush = () => {
    if (!flushPending) {
      flushPending = true;
      setTimeout(flushLogs, 80);
    }
  };

  child.stdout?.on('data', (chunk: Buffer) => {
    if (stdoutBuf.length < MAX_LOG_BYTES) {
      stdoutBuf += chunk.toString('utf8').slice(0, MAX_LOG_BYTES - stdoutBuf.length);
      scheduleFlush();
    }
  });
  child.stderr?.on('data', (chunk: Buffer) => {
    if (stderrBuf.length < MAX_LOG_BYTES) {
      stderrBuf += chunk.toString('utf8').slice(0, MAX_LOG_BYTES - stderrBuf.length);
      scheduleFlush();
    }
  });

  const timer = setTimeout(() => {
    const proc = getKaliProcMap().get(execId);
    if (proc && !proc.cancelled) {
      stderrBuf += `\n[AWM Kali Runtime] Execution exceeded ${Math.round(timeoutMs / 1000)}s limit; terminating PID ${child.pid ?? '?'}.`;
      try {
        child.kill('SIGTERM');
        setTimeout(() => {
          try {
            child.kill('SIGKILL');
          } catch {
            // ignore
          }
        }, 1200);
      } catch {
        // ignore
      }
    }
  }, timeoutMs);
  if (typeof timer.unref === 'function') timer.unref();

  getKaliProcMap().set(execId, { execId, child, cancelled: false, timer });

  child.on('error', (err) => {
    clearTimeout(timer);
    getKaliProcMap().delete(execId);
    const completedAt = new Date().toISOString();
    const durationMs = Math.max(1, Math.round(performance.now() - startMs));
    stderrBuf += `\n${err.message}`;
    db.prepare(`
      UPDATE terminal_executions
      SET status = 'failed', exit_code = -1, stdout_log = ?, stderr_log = ?, duration_ms = ?, completed_at = ?
      WHERE id = ?
    `).run(stdoutBuf, stderrBuf, durationMs, completedAt, execId);
  });

  child.on('close', (code) => {
    clearTimeout(timer);
    const proc = getKaliProcMap().get(execId);
    const wasCancelled = Boolean(proc?.cancelled);
    getKaliProcMap().delete(execId);
    const completedAt = new Date().toISOString();
    const durationMs = Math.max(1, Math.round(performance.now() - startMs));
    const status = wasCancelled ? 'cancelled' : code === 0 ? 'completed' : 'failed';
    db.prepare(`
      UPDATE terminal_executions
      SET status = ?, exit_code = ?, stdout_log = ?, stderr_log = ?, duration_ms = ?, completed_at = ?
      WHERE id = ?
    `).run(status, code ?? -1, stdoutBuf, stderrBuf, durationMs, completedAt, execId);
  });

  return db.prepare('SELECT * FROM terminal_executions WHERE id = ?').get(execId) as TerminalExecutionRecord;
}

export async function runKaliBinaryAndWait(params: {
  sessionId: string;
  engagementId: string;
  organizationId?: string | null;
  departmentId?: string | null;
  runtimeId: string;
  userEmail: string;
  binary: string;
  args: string[];
  timeoutMs?: number;
}): Promise<TerminalExecutionRecord> {
  const hostEngDir = getEngagementWorkspaceRoot(params.engagementId);
  const { binary, args } = validateCommandSafety([params.binary, ...params.args], hostEngDir);
  const cmdStr = [binary, ...args.map((a) => (/[\s]/.test(a) ? `"${a}"` : a))].join(' ');
  const rec = await startKaliOneShotCommand({
    sessionId: params.sessionId,
    engagementId: params.engagementId,
    organizationId: params.organizationId,
    departmentId: params.departmentId,
    runtimeId: params.runtimeId,
    userEmail: params.userEmail,
    commandLine: cmdStr,
    timeoutMs: params.timeoutMs,
  });

  const db = getDb();
  const deadline = Date.now() + (params.timeoutMs ?? DEFAULT_CMD_TIMEOUT_MS) + 2000;
  while (Date.now() < deadline) {
    const latest = db.prepare('SELECT * FROM terminal_executions WHERE id = ?').get(rec.id) as TerminalExecutionRecord;
    if (latest && latest.status !== 'running' && latest.status !== 'queued') {
      return latest;
    }
    await new Promise((r) => setTimeout(r, 120));
  }
  return db.prepare('SELECT * FROM terminal_executions WHERE id = ?').get(rec.id) as TerminalExecutionRecord;
}

export function cancelKaliOneShotExecution(execId: string, cancelledBy: string): boolean {
  const proc = getKaliProcMap().get(execId);
  const db = getDb();
  if (proc) {
    proc.cancelled = true;
    clearTimeout(proc.timer);
    try {
      proc.child.kill('SIGTERM');
      setTimeout(() => {
        try {
          proc.child.kill('SIGKILL');
        } catch {
          // ignore
        }
      }, 800);
    } catch {
      // ignore
    }
  }
  const res = db
    .prepare(
      `UPDATE terminal_executions
       SET status = 'cancelled', stderr_log = stderr_log || ?, completed_at = COALESCE(completed_at, ?)
       WHERE id = ? AND status IN ('running', 'queued')`
    )
    .run(`\n[AWM Kali Runtime] Cancelled by ${cancelledBy}`, new Date().toISOString(), execId);
  return Boolean(proc) || Number(res.changes || 0) > 0;
}

// =========================================================================
// REAL INTERACTIVE KALI BASH PTY ENGINE (SSE STREAMING + STDIN + SIGNALS)
// =========================================================================

const BLOCKED_PTY_TEXT = /(\.env\b|awm-platform\.db|GEMINI_API_KEY|AWM_ADMIN_PASSCODE|169\.254\.169\.254|metadata\.google\.internal)/i;

export function startOrGetKaliPtySession(params: {
  sessionId: string;
  engagementId: string;
  organizationId?: string | null;
  departmentId?: string | null;
  createdBy: string;
  cols?: number;
  rows?: number;
}): ActiveKaliPty {
  if (isKaliAdminStopped()) {
    throw new Error('AWM Managed Kali Linux runtime is STOPPED. Start it in Runtime Manager before opening a shell.');
  }
  const effOrgId = params.organizationId || 'org-default-enterprise';
  const effDeptId = params.departmentId ?? null;
  const existing = getKaliPtyMap().get(params.sessionId);
  if (existing && existing.status === 'running') {
    if (existing.organizationId && existing.organizationId !== effOrgId) {
      throw new Error('Cross-organization tenant isolation blocks access to another tenant PTY session.');
    }
    return existing;
  }

  const envState = ensureKaliEnvironment();
  if (!envState.ok) {
    throw new Error(envState.error || 'AWM Managed Kali mounts not ready');
  }

  // Ensure host engagement workspace exists & is writable by UID 10001 awmkali
  const hostWs = getEngagementWorkspaceRoot(params.engagementId);
  try {
    spawnSync('chown', ['-R', `${KALI_UID}:${KALI_GID}`, hostWs], { timeout: 2000 });
  } catch {
    // ignore
  }

  const safeEng = params.engagementId.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 64) || 'default';
  const chrootCwd = path.posix.join(KALI_WORKSPACE_MOUNT, safeEng);
  const cols = Math.max(40, Math.min(240, params.cols ?? 120));
  const rows = Math.max(12, Math.min(80, params.rows ?? 32));

  const child = spawn(
    'chroot',
    buildChrootNonRootSpawnArgs(
      ['/usr/bin/python3', '-u', PTY_BRIDGE_IN_CHROOT, String(cols), String(rows), chrootCwd],
      params.engagementId
    ),
    {
      shell: false,
      stdio: ['pipe', 'pipe', 'pipe'],
    }
  );

  const ptyObj: ActiveKaliPty = {
    sessionId: params.sessionId,
    engagementId: params.engagementId,
    organizationId: effOrgId,
    departmentId: effDeptId,
    child,
    pid: child.pid ?? null,
    cwd: chrootCwd,
    status: 'running',
    exitCode: null,
    scrollback: '',
    history: [],
    lineBuffer: '',
    emitter: new EventEmitter(),
    createdBy: params.createdBy,
    createdAt: new Date().toISOString(),
    lastActivityAt: new Date().toISOString(),
  };
  ptyObj.emitter.setMaxListeners(25);

  let stdoutLineBuf = '';
  child.stdout?.on('data', (chunk: Buffer) => {
    stdoutLineBuf += chunk.toString('utf8');
    let nlIdx = stdoutLineBuf.indexOf('\n');
    while (nlIdx !== -1) {
      const line = stdoutLineBuf.slice(0, nlIdx).trim();
      stdoutLineBuf = stdoutLineBuf.slice(nlIdx + 1);
      if (line) {
        try {
          const msg = JSON.parse(line) as { type: string; b64?: string; code?: number };
          if (msg.type === 'output' && msg.b64) {
            const decoded = Buffer.from(msg.b64, 'base64').toString('utf8');
            ptyObj.scrollback += decoded;
            if (ptyObj.scrollback.length > MAX_PTY_SCROLLBACK_BYTES) {
              ptyObj.scrollback = ptyObj.scrollback.slice(-MAX_PTY_SCROLLBACK_BYTES);
            }
            ptyObj.lastActivityAt = new Date().toISOString();
            ptyObj.emitter.emit('data', decoded);
          } else if (msg.type === 'exit') {
            ptyObj.status = 'closed';
            ptyObj.exitCode = typeof msg.code === 'number' ? msg.code : 0;
            ptyObj.emitter.emit('exit', ptyObj.exitCode);
          }
        } catch {
          // ignore malformed bridge packet
        }
      }
      nlIdx = stdoutLineBuf.indexOf('\n');
    }
  });

  child.stderr?.on('data', (chunk: Buffer) => {
    const text = chunk.toString('utf8');
    ptyObj.scrollback += text;
    if (ptyObj.scrollback.length > MAX_PTY_SCROLLBACK_BYTES) {
      ptyObj.scrollback = ptyObj.scrollback.slice(-MAX_PTY_SCROLLBACK_BYTES);
    }
    ptyObj.emitter.emit('data', text);
  });

  child.on('close', (code) => {
    if (ptyObj.status === 'running') {
      ptyObj.status = 'closed';
      ptyObj.exitCode = code ?? 0;
      ptyObj.emitter.emit('exit', ptyObj.exitCode);
    }
  });

  getKaliPtyMap().set(params.sessionId, ptyObj);
  return ptyObj;
}

export function writeKaliPtyInput(sessionId: string, data: string, actorEmail: string): { ok: boolean; blocked?: string } {
  const ptyObj = getKaliPtyMap().get(sessionId);
  if (!ptyObj || ptyObj.status !== 'running') {
    throw new Error('Kali PTY shell is not running. Start or reset the interactive shell.');
  }

  // Track entered command lines & enforce engagement exclusion/sensitive path policy before newline submission
  for (const ch of data) {
    if (ch === '\r' || ch === '\n') {
      const cmdLine = ptyObj.lineBuffer.trim();
      ptyObj.lineBuffer = '';
      if (cmdLine) {
        if (BLOCKED_PTY_TEXT.test(cmdLine)) {
          // Send Ctrl+C to discard buffered line and notify user
          ptyObj.child.stdin?.write(JSON.stringify({ type: 'signal', sig: 'SIGINT' }) + '\n');
          const notice = '\r\n[AWM Policy] Command references blocked platform/metadata artifact.\r\n';
          ptyObj.scrollback += notice;
          ptyObj.emitter.emit('data', notice);
          return { ok: false, blocked: 'Blocked sensitive artifact reference' };
        }
        const engCheck = validateEngagementTarget(ptyObj.engagementId, cmdLine, ptyObj.organizationId);
        if (!engCheck.allowed) {
          ptyObj.child.stdin?.write(JSON.stringify({ type: 'signal', sig: 'SIGINT' }) + '\n');
          const notice = `\r\n[AWM Scope] ${engCheck.reason}\r\n`;
          ptyObj.scrollback += notice;
          ptyObj.emitter.emit('data', notice);
          return { ok: false, blocked: engCheck.reason };
        }
        ptyObj.history.unshift(cmdLine);
        if (ptyObj.history.length > 100) ptyObj.history.pop();
        writeRuntimeLog('runtime-awm-kali', 'PTY_COMMAND', 'info', `[${ptyObj.sessionId}] ${cmdLine}`, actorEmail);
      }
    } else if (ch === '\x7f' || ch === '\b') {
      ptyObj.lineBuffer = ptyObj.lineBuffer.slice(0, -1);
    } else if (ch === '\x03') {
      ptyObj.lineBuffer = '';
    } else if (ch.charCodeAt(0) >= 32) {
      ptyObj.lineBuffer += ch;
    }
  }

  ptyObj.lastActivityAt = new Date().toISOString();
  ptyObj.child.stdin?.write(JSON.stringify({ type: 'input', data }) + '\n');
  return { ok: true };
}

export function sendKaliPtySignal(sessionId: string, sig: 'SIGINT' | 'SIGTERM'): boolean {
  const ptyObj = getKaliPtyMap().get(sessionId);
  if (!ptyObj || ptyObj.status !== 'running') return false;
  ptyObj.lineBuffer = '';
  ptyObj.child.stdin?.write(JSON.stringify({ type: 'signal', sig }) + '\n');
  return true;
}

export function resizeKaliPty(sessionId: string, cols: number, rows: number): boolean {
  const ptyObj = getKaliPtyMap().get(sessionId);
  if (!ptyObj || ptyObj.status !== 'running') return false;
  ptyObj.child.stdin?.write(JSON.stringify({ type: 'resize', cols, rows }) + '\n');
  return true;
}

export function resetKaliPtySession(
  sessionId: string,
  engagementId: string,
  actorEmail: string,
  organizationId?: string | null,
  departmentId?: string | null
): ActiveKaliPty {
  const existing = getKaliPtyMap().get(sessionId);
  const resolvedOrg = organizationId ?? existing?.organizationId ?? null;
  const resolvedDept = departmentId !== undefined ? departmentId : existing?.departmentId ?? null;
  if (existing) {
    try {
      existing.child.kill('SIGTERM');
    } catch {
      // ignore
    }
    existing.status = 'closed';
    getKaliPtyMap().delete(sessionId);
  }
  return startOrGetKaliPtySession({
    sessionId,
    engagementId,
    organizationId: resolvedOrg,
    departmentId: resolvedDept,
    createdBy: actorEmail,
  });
}

export function getKaliPtySessionSnapshot(sessionId: string): {
  exists: boolean;
  status: 'running' | 'closed';
  pid: number | null;
  cwd: string;
  scrollback: string;
  history: string[];
  exitCode: number | null;
} {
  const ptyObj = getKaliPtyMap().get(sessionId);
  if (!ptyObj) {
    return { exists: false, status: 'closed', pid: null, cwd: KALI_WORKSPACE_MOUNT, scrollback: '', history: [], exitCode: null };
  }
  return {
    exists: true,
    status: ptyObj.status,
    pid: ptyObj.pid,
    cwd: ptyObj.cwd,
    scrollback: ptyObj.scrollback,
    history: ptyObj.history,
    exitCode: ptyObj.exitCode,
  };
}

export function subscribeKaliPtySession(
  sessionId: string,
  onData: (chunk: string) => void,
  onExit: (code: number) => void
): () => void {
  const ptyObj = getKaliPtyMap().get(sessionId);
  if (!ptyObj) return () => {};
  ptyObj.emitter.on('data', onData);
  ptyObj.emitter.on('exit', onExit);
  return () => {
    ptyObj.emitter.off('data', onData);
    ptyObj.emitter.off('exit', onExit);
  };
}
