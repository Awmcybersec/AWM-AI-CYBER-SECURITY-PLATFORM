import type { DatabaseSync } from 'node:sqlite';

interface RuleSeed {
  id: string;
  name: string;
  description: string;
  category: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  logic_type: 'pattern' | 'threshold' | 'correlation' | 'uba' | 'ioc';
  pattern: Record<string, unknown>;
  windowSec: number;
  threshold: number;
  mitreTactic: string;
  mitreTechnique: string;
}

const DEFAULT_SOC_RULES: RuleSeed[] = [
  {
    id: 'rule-brute-force',
    name: 'Authentication Brute Force Spike',
    description: 'Detects >= 5 failed authentication attempts from the same source IP within 5 minutes across Windows (4625) or Linux sshd.',
    category: 'brute_force',
    severity: 'high',
    logic_type: 'threshold',
    pattern: { outcome: 'failure', action_in: ['logon_failed', 'ssh_failed', 'auth_failed'], groupBy: 'src_ip' },
    windowSec: 300,
    threshold: 5,
    mitreTactic: 'Credential Access',
    mitreTechnique: 'T1110.001',
  },
  {
    id: 'rule-password-spray',
    name: 'Distributed Password Spraying',
    description: 'Detects single source IP attempting failed logons across >= 3 distinct user accounts in a 10-minute window.',
    category: 'password_spraying',
    severity: 'high',
    logic_type: 'correlation',
    pattern: { outcome: 'failure', distinctField: 'user_name', groupBy: 'src_ip' },
    windowSec: 600,
    threshold: 3,
    mitreTactic: 'Credential Access',
    mitreTechnique: 'T1110.003',
  },
  {
    id: 'rule-suspicious-auth-bypass',
    name: 'Brute Force Followed by Successful Authentication',
    description: 'Correlates multiple failed logons from a source IP followed by a successful login on the same host/user.',
    category: 'suspicious_authentication',
    severity: 'critical',
    logic_type: 'correlation',
    pattern: { sequence: ['failure', 'success'], groupBy: 'src_ip' },
    windowSec: 900,
    threshold: 3,
    mitreTactic: 'Initial Access',
    mitreTechnique: 'T1078',
  },
  {
    id: 'rule-priv-esc',
    name: 'Privilege Escalation / Special Privilege Assignment',
    description: 'Detects Windows Event 4672, sudo root escalation, or IAM/RBAC role elevation events.',
    category: 'privilege_escalation',
    severity: 'high',
    logic_type: 'pattern',
    pattern: { regex: '(sudo:\\s+.*COMMAND=|special privileges assigned|EventID=4672|uid=0|role.*admin|SeDebugPrivilege)' },
    windowSec: 300,
    threshold: 1,
    mitreTactic: 'Privilege Escalation',
    mitreTechnique: 'T1548',
  },
  {
    id: 'rule-account-creation',
    name: 'Unauthorized Local/Domain Account Creation',
    description: 'Detects user account creation (Event 4720, useradd, adduser, net user /add).',
    category: 'unauthorized_account_creation',
    severity: 'high',
    logic_type: 'pattern',
    pattern: { regex: '(EventID=4720|useradd|adduser|net user\\s+\\S+\\s+/add|new user: name=)' },
    windowSec: 300,
    threshold: 1,
    mitreTactic: 'Persistence',
    mitreTechnique: 'T1136.001',
  },
  {
    id: 'rule-encoded-powershell',
    name: 'Encoded or Obfuscated PowerShell Execution',
    description: 'Detects PowerShell invocation with -EncodedCommand, -enc, IEX, DownloadString, or hidden window flags.',
    category: 'suspicious_powershell',
    severity: 'critical',
    logic_type: 'pattern',
    pattern: { regex: '(powershell(\\.exe)?\\s+.*(-enc|-encodedcommand|frombase64string|iex\\(|downloadstring|-w\\s+hidden))' },
    windowSec: 300,
    threshold: 1,
    mitreTactic: 'Execution',
    mitreTechnique: 'T1059.001',
  },
  {
    id: 'rule-suspicious-process',
    name: 'Suspicious Shell / Living-off-the-Land Process Execution',
    description: 'Detects suspicious child processes or LOLBins (certutil -urlcache, mshta, rundll32, nc -e, bash -i, curl|sh).',
    category: 'suspicious_process',
    severity: 'high',
    logic_type: 'pattern',
    pattern: { regex: '(certutil.*-urlcache|mshta\\s+http|rundll32.*javascript|nc\\s+-e|bash\\s+-i|curl\\s+.*\\|\\s*(ba)?sh|whoami\\s*/all|mimikatz)' },
    windowSec: 300,
    threshold: 1,
    mitreTactic: 'Execution',
    mitreTechnique: 'T1059',
  },
  {
    id: 'rule-persistence',
    name: 'Host Persistence Mechanism Modified',
    description: 'Detects scheduled task creation (schtasks), registry Run key edits, systemd unit drops, or cron modifications.',
    category: 'persistence',
    severity: 'high',
    logic_type: 'pattern',
    pattern: { regex: '(schtasks\\s+/create|CurrentVersion\\\\Run|/etc/cron|systemctl\\s+enable|crontab\\s+-e|EventID=4698)' },
    windowSec: 300,
    threshold: 1,
    mitreTactic: 'Persistence',
    mitreTechnique: 'T1053.005',
  },
  {
    id: 'rule-lateral-movement',
    name: 'Lateral Movement Pivot Activity',
    description: 'Detects WMI/WinRM/PsExec remote execution or single source pivoting across >= 2 internal hosts via SMB/RDP/SSH.',
    category: 'lateral_movement',
    severity: 'critical',
    logic_type: 'correlation',
    pattern: { regex: '(psexec|wmic\\s+/node:|winrm|invoke-command|dst_port=(445|3389|5985|22))', distinctField: 'dst_ip' },
    windowSec: 600,
    threshold: 2,
    mitreTactic: 'Lateral Movement',
    mitreTechnique: 'T1021',
  },
  {
    id: 'rule-c2-ioc',
    name: 'Threat Intelligence IOC / C2 Indicator Match',
    description: 'Triggers when any ingested event IP, domain, URL, or file hash matches an active Threat Intelligence IOC.',
    category: 'command_and_control',
    severity: 'critical',
    logic_type: 'ioc',
    pattern: { matchActiveIocs: true },
    windowSec: 300,
    threshold: 1,
    mitreTactic: 'Command and Control',
    mitreTechnique: 'T1071',
  },
  {
    id: 'rule-dns-anomaly',
    name: 'DNS Tunneling / High-Entropy Domain Anomaly',
    description: 'Detects suspiciously long or high-entropy DNS subdomains (>= 36 chars or TXT record spikes) indicative of DNS tunneling or DGA.',
    category: 'dns_anomaly',
    severity: 'medium',
    logic_type: 'pattern',
    pattern: { dnsTunnelHeuristic: true, minSubdomainLength: 36 },
    windowSec: 300,
    threshold: 1,
    mitreTactic: 'Command and Control',
    mitreTechnique: 'T1071.004',
  },
  {
    id: 'rule-data-exfil',
    name: 'Potential Data Exfiltration Spike',
    description: 'Detects large outbound archive/upload commands (tar/zip/curl -T/scp/rclone) or large egress bytes indicators.',
    category: 'data_exfiltration',
    severity: 'high',
    logic_type: 'pattern',
    pattern: { regex: '(rclone\\s+copy|curl\\s+(-F|-T|--upload-file)|scp\\s+-r|tar\\s+-czf.*&&.*(curl|nc)|bytes_out=[5-9]\\d{7,})' },
    windowSec: 300,
    threshold: 1,
    mitreTactic: 'Exfiltration',
    mitreTechnique: 'T1041',
  },
  {
    id: 'rule-ransomware-behavior',
    name: 'Ransomware Shadow Copy / Recovery Deletion',
    description: 'Detects vssadmin shadow deletion, bcdedit recovery disable, wbadmin catalog delete, or mass file encryption extensions.',
    category: 'malware_ransomware',
    severity: 'critical',
    logic_type: 'pattern',
    pattern: { regex: '(vssadmin(\\s+\\.exe)?\\s+delete\\s+shadows|wbadmin\\s+delete\\s+catalog|bcdedit.*recoveryenabled\\s+no|wmic\\s+shadowcopy\\s+delete|\\.locked\\b|\\.enc\\b)' },
    windowSec: 300,
    threshold: 1,
    mitreTactic: 'Impact',
    mitreTechnique: 'T1490',
  },
  {
    id: 'rule-suspicious-network',
    name: 'Suspicious Outbound / Tor / Non-Standard Port Connection',
    description: 'Detects firewall blocks/allows targeting high-risk ports (4444, 1337, 9001, 9050, 31337) or reverse shell egress.',
    category: 'suspicious_network',
    severity: 'medium',
    logic_type: 'pattern',
    pattern: { ports: [4444, 1337, 5555, 6667, 9001, 9050, 31337] },
    windowSec: 300,
    threshold: 1,
    mitreTactic: 'Command and Control',
    mitreTechnique: 'T1571',
  },
  {
    id: 'rule-config-tampering',
    name: 'Unauthorized Security / Audit Configuration Change',
    description: 'Detects audit log clearing (Event 1102 / wevtutil cl), firewall disablement, or SSHD config weakening.',
    category: 'config_change',
    severity: 'high',
    logic_type: 'pattern',
    pattern: { regex: '(EventID=1102|wevtutil\\s+cl|ufw\\s+disable|iptables\\s+-F|setenforce\\s+0|PermitRootLogin\\s+yes)' },
    windowSec: 300,
    threshold: 1,
    mitreTactic: 'Defense Evasion',
    mitreTechnique: 'T1562.001',
  },
  {
    id: 'rule-web-attack',
    name: 'Web Application Injection / Traversal Exploitation Probe',
    description: 'Detects SQLi, XSS, SSRF metadata (169.254.169.254), path traversal, or webshell hits in HTTP/Nginx/WAF logs.',
    category: 'web_attack',
    severity: 'high',
    logic_type: 'pattern',
    pattern: { regex: '(union\\s+select|1=1|\\bselect\\b.*\\bfrom\\b|<script>|\\.\\./\\.\\./|169\\.254\\.169\\.254|/etc/passwd|cmd\\.jsp|shell\\.php)' },
    windowSec: 300,
    threshold: 1,
    mitreTactic: 'Initial Access',
    mitreTechnique: 'T1190',
  },
  {
    id: 'rule-uba-anomaly',
    name: 'UBA Off-Hours Administrative / First-Seen Host Anomaly',
    description: 'Detects privileged or unusual off-hours (00:00-05:00 UTC) authentication or multi-host access deviation from baseline.',
    category: 'uba_anomaly',
    severity: 'medium',
    logic_type: 'uba',
    pattern: { offHoursUtcStart: 0, offHoursUtcEnd: 5, requireOutcomeSuccess: true },
    windowSec: 3600,
    threshold: 1,
    mitreTactic: 'Initial Access',
    mitreTechnique: 'T1078.002',
  },
];

interface IocSeed {
  id: string;
  type: 'ip' | 'domain' | 'url' | 'sha256' | 'md5' | 'sha1' | 'malware_family';
  value: string;
  family: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  confidence: number;
  tags: string[];
  notes: string;
}

const OFFLINE_IOC_SEEDS: IocSeed[] = [
  {
    id: 'ioc-offline-1',
    type: 'ip',
    value: '198.51.100.42',
    family: 'CobaltStrike-Beacon-Lab',
    severity: 'critical',
    confidence: 95,
    tags: ['c2', 'beacon', 'rfc5737-test'],
    notes: 'RFC 5737 TEST-NET-2 simulated C2 indicator for offline threat-intel correlation.',
  },
  {
    id: 'ioc-offline-2',
    type: 'ip',
    value: '203.0.113.77',
    family: 'Sliver-Implant-Lab',
    severity: 'high',
    confidence: 90,
    tags: ['c2', 'exfil', 'rfc5737-test'],
    notes: 'RFC 5737 TEST-NET-3 simulated exfiltration destination indicator.',
  },
  {
    id: 'ioc-offline-3',
    type: 'ip',
    value: '185.220.101.1',
    family: 'Tor-Exit-Catalog',
    severity: 'medium',
    confidence: 80,
    tags: ['anonymizer', 'tor-exit'],
    notes: 'Public Tor exit node indicator in offline catalog.',
  },
  {
    id: 'ioc-offline-4',
    type: 'domain',
    value: 'c2-update.awm-lab.invalid',
    family: 'AsyncRAT-C2',
    severity: 'critical',
    confidence: 95,
    tags: ['c2', 'rat', 'invalid-tld'],
    notes: 'Reserved .invalid domain indicator for deterministic SOC C2 correlation.',
  },
  {
    id: 'ioc-offline-5',
    type: 'domain',
    value: 'exfil-drop.awm-lab.invalid',
    family: 'Ransomware-Exfil',
    severity: 'critical',
    confidence: 92,
    tags: ['exfiltration', 'ransomware'],
    notes: 'Reserved .invalid domain indicator for DNS/HTTP exfiltration verification.',
  },
  {
    id: 'ioc-offline-6',
    type: 'domain',
    value: 'interact.sh',
    family: 'OAST-Callback-Domain',
    severity: 'medium',
    confidence: 70,
    tags: ['oast', 'recon'],
    notes: 'Out-of-band callback domain frequently observed in exploitation scanning.',
  },
  {
    id: 'ioc-offline-7',
    type: 'sha256',
    value: '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',
    family: 'EICAR-Standard-AV-Test',
    severity: 'high',
    confidence: 100,
    tags: ['test-signature', 'eicar'],
    notes: 'Standard EICAR test file SHA-256 checksum.',
  },
  {
    id: 'ioc-offline-8',
    type: 'sha256',
    value: '44d88612fea8a8f36de82e1278abb02f44d88612fea8a8f36de82e1278abb02f',
    family: 'Mimikatz-Secur32-Dump',
    severity: 'critical',
    confidence: 96,
    tags: ['credential-dump', 'lsass'],
    notes: 'Credential harvesting tool signature indicator.',
  },
  {
    id: 'ioc-offline-9',
    type: 'url',
    value: 'http://c2-update.awm-lab.invalid/stage2.ps1',
    family: 'PowerShell-Stager',
    severity: 'critical',
    confidence: 95,
    tags: ['stager', 'powershell'],
    notes: 'Malicious PowerShell stager URL indicator.',
  },
  {
    id: 'ioc-offline-10',
    type: 'malware_family',
    value: 'LockBit-3.0',
    family: 'LockBit-3.0',
    severity: 'critical',
    confidence: 95,
    tags: ['ransomware', 'extortion'],
    notes: 'Tracked ransomware family taxonomy entry.',
  },
  {
    id: 'ioc-offline-11',
    type: 'malware_family',
    value: 'LummaStealer',
    family: 'LummaStealer',
    severity: 'high',
    confidence: 90,
    tags: ['infostealer', 'credentials'],
    notes: 'Tracked infostealer family taxonomy entry.',
  },
];

export function seedSocDefaults(db: DatabaseSync, now: string) {
  try {
    const insertRule = db.prepare(`
      INSERT INTO soc_detection_rules (
        id, name, description, category, severity, logic_type, pattern_json,
        correlation_window_sec, threshold_count, mitre_tactic, mitre_technique,
        enabled, hit_count, last_triggered_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 0, NULL, ?)
      ON CONFLICT(id) DO UPDATE SET
        name = excluded.name,
        description = excluded.description,
        category = excluded.category,
        severity = excluded.severity,
        logic_type = excluded.logic_type,
        pattern_json = excluded.pattern_json,
        correlation_window_sec = excluded.correlation_window_sec,
        threshold_count = excluded.threshold_count,
        mitre_tactic = excluded.mitre_tactic,
        mitre_technique = excluded.mitre_technique
    `);

    for (const r of DEFAULT_SOC_RULES) {
      insertRule.run(
        r.id,
        r.name,
        r.description,
        r.category,
        r.severity,
        r.logic_type,
        JSON.stringify(r.pattern),
        r.windowSec,
        r.threshold,
        r.mitreTactic,
        r.mitreTechnique,
        now
      );
    }

    const insertIoc = db.prepare(`
      INSERT OR IGNORE INTO soc_iocs (
        id, indicator_type, value, threat_family, severity, confidence_score,
        status, source, tags_json, first_seen, last_seen, hit_count, notes, organization_id
      ) VALUES (?, ?, ?, ?, ?, ?, 'active', 'curated_offline_intel', ?, ?, ?, 0, ?, 'platform')
    `);

    for (const ioc of OFFLINE_IOC_SEEDS) {
      insertIoc.run(
        ioc.id,
        ioc.type,
        ioc.value,
        ioc.family,
        ioc.severity,
        ioc.confidence,
        JSON.stringify(ioc.tags),
        now,
        now,
        ioc.notes
      );
    }

    db.prepare(`
      INSERT OR IGNORE INTO soc_collectors (
        id, name, source_type, transport, endpoint_or_path, status,
        eps, ingested_count, error_count, last_event_at, last_error,
        config_json, organization_id, created_by, created_at, updated_at
      ) VALUES (?, ?, 'json_stream', 'api_push', '/api/soc/events', 'OPERATIONAL', 0, 0, 0, NULL, NULL, ?, 'platform', 'system', ?, ?)
    `).run(
      'collector-api-default',
      'AWM Native SIEM API & Syslog Push Receiver',
      JSON.stringify({ acceptedFormats: ['windows_event', 'sysmon', 'linux_auth', 'syslog', 'nginx', 'firewall', 'json'] }),
      now,
      now
    );

    db.prepare(`
      INSERT OR IGNORE INTO soc_hunting_queries (
        id, name, description, filter_json, organization_id, created_by, last_run_at, last_hit_count, created_at
      ) VALUES (?, ?, ?, ?, 'platform', 'system', NULL, 0, ?)
    `).run(
      'hunt-encoded-powershell',
      'Encoded PowerShell & LOLBin Execution',
      'Searches process command lines for encoded PowerShell flags, IEX, or certutil stagers.',
      JSON.stringify({ text: '-enc', severity: '' }),
      now
    );
  } catch {
    // ignore before migration v8
  }
}
