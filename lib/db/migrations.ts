export interface Migration {
  version: number;
  name: string;
  sql: string;
}

export const MIGRATIONS: Migration[] = [
  {
    version: 1,
    name: '001_initial_enterprise_schema',
    sql: `
      CREATE TABLE IF NOT EXISTS schema_migrations (
        version INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        applied_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        email TEXT NOT NULL UNIQUE,
        name TEXT NOT NULL,
        role TEXT NOT NULL CHECK(role IN ('admin', 'lead_analyst', 'analyst', 'viewer')),
        password_hash TEXT NOT NULL,
        password_salt TEXT NOT NULL,
        created_at TEXT NOT NULL,
        last_login_at TEXT
      );

      CREATE TABLE IF NOT EXISTS sessions (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        expires_at TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS assets (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        type TEXT NOT NULL,
        target_value TEXT NOT NULL,
        environment TEXT NOT NULL CHECK(environment IN ('local_fixture', 'staging', 'production')),
        authorized_scope_patterns TEXT NOT NULL,
        authorization_status TEXT NOT NULL CHECK(authorization_status IN ('pending', 'authorized', 'revoked')),
        owner TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS approvals (
        id TEXT PRIMARY KEY,
        asset_id TEXT NOT NULL,
        engine_id TEXT NOT NULL,
        requested_by TEXT NOT NULL,
        approved_by TEXT,
        status TEXT NOT NULL CHECK(status IN ('pending', 'approved', 'rejected', 'expired')),
        scope_summary TEXT NOT NULL,
        justification TEXT NOT NULL,
        expires_at TEXT,
        created_at TEXT NOT NULL,
        decided_at TEXT,
        FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS scan_jobs (
        id TEXT PRIMARY KEY,
        asset_id TEXT,
        engine_id TEXT NOT NULL,
        engine_name TEXT NOT NULL,
        mode TEXT NOT NULL CHECK(mode IN ('passive', 'active', 'static')),
        status TEXT NOT NULL CHECK(status IN ('queued', 'running', 'completed', 'cancelled', 'failed')),
        progress INTEGER NOT NULL DEFAULT 0,
        target_summary TEXT NOT NULL,
        config_json TEXT NOT NULL,
        started_by TEXT NOT NULL,
        approval_id TEXT,
        error_message TEXT,
        started_at TEXT,
        completed_at TEXT,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS evidence (
        id TEXT PRIMARY KEY,
        scan_id TEXT NOT NULL,
        asset_id TEXT,
        engine_id TEXT NOT NULL,
        evidence_type TEXT NOT NULL,
        title TEXT NOT NULL,
        content_json TEXT NOT NULL,
        raw_excerpt TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (scan_id) REFERENCES scan_jobs(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS findings (
        id TEXT PRIMARY KEY,
        scan_id TEXT NOT NULL,
        asset_id TEXT,
        engine_id TEXT NOT NULL,
        title TEXT NOT NULL,
        category TEXT NOT NULL,
        severity TEXT NOT NULL CHECK(severity IN ('critical', 'high', 'medium', 'low', 'info')),
        confidence TEXT NOT NULL CHECK(confidence IN ('confirmed', 'firm', 'tentative')),
        affected_component TEXT NOT NULL,
        detection_method TEXT NOT NULL,
        evidence_id TEXT,
        verification_instructions TEXT NOT NULL,
        remediation_guidance TEXT NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('open', 'in_review', 'verified', 'false_positive', 'remediated')),
        assigned_to TEXT,
        fingerprint TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (scan_id) REFERENCES scan_jobs(id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
      CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
      CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(fingerprint);
      CREATE INDEX IF NOT EXISTS idx_scans_engine ON scan_jobs(engine_id);
      CREATE INDEX IF NOT EXISTS idx_scans_status ON scan_jobs(status);
    `,
  },
  {
    version: 2,
    name: '002_http_oast_engines_ai_audit',
    sql: `
      CREATE TABLE IF NOT EXISTS http_history (
        id TEXT PRIMARY KEY,
        asset_id TEXT,
        scan_id TEXT,
        method TEXT NOT NULL,
        url TEXT NOT NULL,
        host TEXT NOT NULL,
        path TEXT NOT NULL,
        status_code INTEGER NOT NULL,
        content_type TEXT NOT NULL,
        request_headers_json TEXT NOT NULL,
        request_body TEXT NOT NULL,
        response_headers_json TEXT NOT NULL,
        response_body TEXT NOT NULL,
        duration_ms INTEGER NOT NULL,
        size_bytes INTEGER NOT NULL,
        is_intercepted INTEGER NOT NULL DEFAULT 0,
        intercept_action TEXT,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS proxy_queue (
        id TEXT PRIMARY KEY,
        asset_id TEXT,
        method TEXT NOT NULL,
        url TEXT NOT NULL,
        headers_json TEXT NOT NULL,
        body TEXT NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('pending', 'forwarded', 'dropped')),
        response_status INTEGER,
        response_headers_json TEXT,
        response_body TEXT,
        created_at TEXT NOT NULL,
        resolved_at TEXT
      );

      CREATE TABLE IF NOT EXISTS oast_tokens (
        token TEXT PRIMARY KEY,
        scan_id TEXT,
        asset_id TEXT,
        label TEXT NOT NULL,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS oast_callbacks (
        id TEXT PRIMARY KEY,
        token TEXT NOT NULL,
        protocol TEXT NOT NULL CHECK(protocol IN ('http', 'dns')),
        scan_id TEXT,
        asset_id TEXT,
        source_ip TEXT NOT NULL,
        method TEXT NOT NULL,
        path TEXT NOT NULL,
        headers_json TEXT NOT NULL,
        body TEXT NOT NULL,
        recorded_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS engine_health (
        engine_id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        category TEXT NOT NULL,
        version TEXT NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('OPERATIONAL', 'DEGRADED', 'NOT CONFIGURED', 'BLOCKED', 'FAILED', 'NOT IMPLEMENTED')),
        capabilities_json TEXT NOT NULL,
        required_permissions TEXT NOT NULL,
        last_execution_at TEXT,
        last_test_status TEXT,
        runtime_limitations TEXT NOT NULL,
        error_details TEXT,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ai_providers (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        provider_type TEXT NOT NULL CHECK(provider_type IN ('gemini', 'openai_compatible', 'groq', 'anthropic_compatible')),
        model_id TEXT NOT NULL,
        endpoint_url TEXT,
        enabled INTEGER NOT NULL DEFAULT 1,
        is_default INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL CHECK(status IN ('OPERATIONAL', 'NOT CONFIGURED', 'FAILED', 'DISABLED')),
        last_tested_at TEXT,
        last_error TEXT,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ai_analyses (
        id TEXT PRIMARY KEY,
        provider_id TEXT NOT NULL,
        model_id TEXT NOT NULL,
        analysis_type TEXT NOT NULL,
        target_ids_json TEXT NOT NULL,
        prompt_summary TEXT NOT NULL,
        response_markdown TEXT NOT NULL,
        is_hypothesis INTEGER NOT NULL DEFAULT 1,
        tokens_used INTEGER NOT NULL DEFAULT 0,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS audit_logs (
        id TEXT PRIMARY KEY,
        user_id TEXT,
        user_email TEXT NOT NULL,
        action TEXT NOT NULL,
        resource_type TEXT NOT NULL,
        resource_id TEXT,
        details_json TEXT NOT NULL,
        ip_address TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS notifications (
        id TEXT PRIMARY KEY,
        title TEXT NOT NULL,
        message TEXT NOT NULL,
        severity TEXT NOT NULL,
        read INTEGER NOT NULL DEFAULT 0,
        link_view TEXT,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS custom_templates (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        severity TEXT NOT NULL,
        protocol TEXT NOT NULL,
        yaml_content TEXT NOT NULL,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
    `,
  },
  {
    version: 3,
    name: '003_security_audit_integrity_and_ca',
    sql: `
      ALTER TABLE audit_logs ADD COLUMN prev_hash TEXT;
      ALTER TABLE audit_logs ADD COLUMN entry_hash TEXT;

      CREATE TABLE IF NOT EXISTS platform_settings (
        key TEXT PRIMARY KEY,
        value_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_http_history_created ON http_history(created_at);
      CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at);
      CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);
    `,
  },
  {
    version: 4,
    name: '004_offensive_runtimes_engagements_intel',
    sql: `
      CREATE TABLE IF NOT EXISTS execution_runtimes (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        runtime_type TEXT NOT NULL CHECK(runtime_type IN ('local_server', 'local_agent', 'cloud_kali')),
        status TEXT NOT NULL CHECK(status IN ('OPERATIONAL', 'DEGRADED', 'NOT CONFIGURED', 'NOT DEPLOYED', 'OFFLINE')),
        endpoint_url TEXT,
        pairing_token_hash TEXT,
        os_info TEXT,
        cpu_cores INTEGER NOT NULL DEFAULT 0,
        memory_mb INTEGER NOT NULL DEFAULT 0,
        workspace_root TEXT,
        installed_tools_json TEXT NOT NULL DEFAULT '[]',
        last_heartbeat_at TEXT,
        last_error TEXT,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS engagements (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        description TEXT NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('active', 'paused', 'completed')),
        target_scope TEXT NOT NULL,
        exclusions TEXT NOT NULL DEFAULT '',
        rules_of_engagement TEXT NOT NULL DEFAULT '',
        assigned_users_json TEXT NOT NULL DEFAULT '[]',
        default_runtime_id TEXT,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS terminal_sessions (
        id TEXT PRIMARY KEY,
        engagement_id TEXT NOT NULL,
        runtime_id TEXT NOT NULL,
        title TEXT NOT NULL,
        cwd TEXT NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('active', 'closed')),
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS terminal_executions (
        id TEXT PRIMARY KEY,
        session_id TEXT NOT NULL,
        engagement_id TEXT NOT NULL,
        runtime_id TEXT NOT NULL,
        user_email TEXT NOT NULL,
        pid INTEGER,
        cwd TEXT NOT NULL,
        command TEXT NOT NULL,
        args_json TEXT NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('queued', 'running', 'completed', 'cancelled', 'failed')),
        exit_code INTEGER,
        stdout_log TEXT NOT NULL DEFAULT '',
        stderr_log TEXT NOT NULL DEFAULT '',
        duration_ms INTEGER,
        started_at TEXT NOT NULL,
        completed_at TEXT
      );

      CREATE TABLE IF NOT EXISTS discovered_assets (
        id TEXT PRIMARY KEY,
        engagement_id TEXT NOT NULL,
        scan_id TEXT,
        asset_type TEXT NOT NULL,
        value TEXT NOT NULL,
        parent_value TEXT,
        metadata_json TEXT NOT NULL DEFAULT '{}',
        source_engine TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS attack_paths (
        id TEXT PRIMARY KEY,
        engagement_id TEXT NOT NULL,
        title TEXT NOT NULL,
        confidence_tier TEXT NOT NULL CHECK(confidence_tier IN ('CONFIRMED', 'POTENTIAL', 'UNVERIFIED_HYPOTHESIS')),
        nodes_json TEXT NOT NULL,
        edges_json TEXT NOT NULL,
        evidence_ids_json TEXT NOT NULL,
        impact TEXT NOT NULL,
        validation_steps TEXT NOT NULL,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      ALTER TABLE scan_jobs ADD COLUMN engagement_id TEXT;
      ALTER TABLE findings ADD COLUMN engagement_id TEXT;
      ALTER TABLE evidence ADD COLUMN engagement_id TEXT;
      ALTER TABLE http_history ADD COLUMN engagement_id TEXT;
      ALTER TABLE http_history ADD COLUMN source TEXT;
      ALTER TABLE proxy_queue ADD COLUMN engagement_id TEXT;

      CREATE INDEX IF NOT EXISTS idx_terminal_exec_session ON terminal_executions(session_id, started_at);
      CREATE INDEX IF NOT EXISTS idx_terminal_exec_runtime ON terminal_executions(runtime_id, status);
      CREATE INDEX IF NOT EXISTS idx_discovered_assets_eng ON discovered_assets(engagement_id, asset_type);
      CREATE INDEX IF NOT EXISTS idx_attack_paths_eng ON attack_paths(engagement_id);
      CREATE INDEX IF NOT EXISTS idx_http_history_source ON http_history(source);
    `,
  },
  {
    version: 5,
    name: '005_managed_kali_runtime_and_logs',
    sql: `
      CREATE TABLE execution_runtimes_v5 (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        runtime_type TEXT NOT NULL CHECK(runtime_type IN ('local_server', 'managed_kali', 'local_agent', 'cloud_kali')),
        status TEXT NOT NULL CHECK(status IN ('OPERATIONAL', 'DEGRADED', 'STOPPED', 'NOT CONFIGURED', 'NOT DEPLOYED', 'OFFLINE')),
        endpoint_url TEXT,
        pairing_token_hash TEXT,
        os_info TEXT,
        cpu_cores INTEGER NOT NULL DEFAULT 0,
        memory_mb INTEGER NOT NULL DEFAULT 0,
        workspace_root TEXT,
        installed_tools_json TEXT NOT NULL DEFAULT '[]',
        last_heartbeat_at TEXT,
        last_error TEXT,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      INSERT INTO execution_runtimes_v5 (
        id, name, runtime_type, status, endpoint_url, pairing_token_hash,
        os_info, cpu_cores, memory_mb, workspace_root, installed_tools_json,
        last_heartbeat_at, last_error, created_by, created_at
      )
      SELECT
        id, name, runtime_type, status, endpoint_url, pairing_token_hash,
        os_info, cpu_cores, memory_mb, workspace_root, installed_tools_json,
        last_heartbeat_at, last_error, created_by, created_at
      FROM execution_runtimes;

      DROP TABLE execution_runtimes;
      ALTER TABLE execution_runtimes_v5 RENAME TO execution_runtimes;

      CREATE TABLE IF NOT EXISTS runtime_logs (
        id TEXT PRIMARY KEY,
        runtime_id TEXT NOT NULL,
        action TEXT NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('success', 'failed', 'info')),
        output TEXT NOT NULL DEFAULT '',
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_runtime_logs_rid ON runtime_logs(runtime_id, created_at);
    `,
  },
  {
    version: 6,
    name: '006_kali_desktop_and_resource_policies',
    sql: `
      CREATE TABLE IF NOT EXISTS desktop_sessions (
        id TEXT PRIMARY KEY,
        engagement_id TEXT NOT NULL,
        runtime_id TEXT NOT NULL,
        display TEXT NOT NULL,
        vnc_port INTEGER NOT NULL,
        pid INTEGER,
        status TEXT NOT NULL CHECK(status IN ('running', 'stopped', 'failed')),
        resolution TEXT NOT NULL,
        dpi INTEGER NOT NULL DEFAULT 96,
        created_by TEXT NOT NULL,
        started_at TEXT NOT NULL,
        last_active_at TEXT NOT NULL,
        stopped_at TEXT,
        recovery_note TEXT
      );

      CREATE TABLE IF NOT EXISTS desktop_ws_tickets (
        ticket_hash TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        user_email TEXT NOT NULL,
        user_role TEXT NOT NULL,
        vnc_port INTEGER NOT NULL,
        display TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        consumed_at TEXT,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS runtime_resource_policies (
        runtime_id TEXT PRIMARY KEY,
        max_ram_mb INTEGER,
        max_cpu_percent INTEGER,
        max_disk_mb INTEGER,
        desktop_resolution TEXT NOT NULL DEFAULT '1280x800',
        auto_recover INTEGER NOT NULL DEFAULT 1,
        updated_by TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_desktop_sessions_status ON desktop_sessions(status, last_active_at);
      CREATE INDEX IF NOT EXISTS idx_desktop_ws_tickets_exp ON desktop_ws_tickets(expires_at);
    `,
  },
  {
    version: 7,
    name: '007_ai_bug_hunter_agents_and_remediation',
    sql: `
      CREATE TABLE IF NOT EXISTS ai_assessments (
        id TEXT PRIMARY KEY,
        engagement_id TEXT NOT NULL,
        asset_id TEXT NOT NULL,
        target_url TEXT NOT NULL,
        execution_mode TEXT NOT NULL CHECK(execution_mode IN ('autonomous_ai', 'human_supervised_ai', 'human_manual')),
        status TEXT NOT NULL CHECK(status IN ('running', 'paused', 'awaiting_approval', 'completed', 'stopped', 'failed')),
        current_stage TEXT NOT NULL,
        automation_ratio_pct INTEGER NOT NULL DEFAULT 70,
        selected_engines_json TEXT NOT NULL DEFAULT '[]',
        plan_json TEXT NOT NULL DEFAULT '{}',
        attack_surface_json TEXT NOT NULL DEFAULT '{}',
        limitations_json TEXT NOT NULL DEFAULT '[]',
        started_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        completed_at TEXT
      );

      CREATE TABLE IF NOT EXISTS ai_agent_tasks (
        id TEXT PRIMARY KEY,
        assessment_id TEXT NOT NULL,
        agent_id TEXT NOT NULL,
        agent_name TEXT NOT NULL,
        stage TEXT NOT NULL,
        task_title TEXT NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('queued', 'running', 'awaiting_approval', 'completed', 'rejected', 'skipped', 'failed', 'paused')),
        assigned_operator TEXT,
        engine_id TEXT,
        scan_id TEXT,
        approval_id TEXT,
        input_json TEXT NOT NULL DEFAULT '{}',
        output_json TEXT NOT NULL DEFAULT '{}',
        evidence_ids_json TEXT NOT NULL DEFAULT '[]',
        error_message TEXT,
        started_at TEXT,
        completed_at TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY (assessment_id) REFERENCES ai_assessments(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS remediation_proposals (
        id TEXT PRIMARY KEY,
        assessment_id TEXT,
        finding_id TEXT NOT NULL,
        title TEXT NOT NULL,
        rationale TEXT NOT NULL,
        patch_before TEXT NOT NULL,
        patch_after TEXT NOT NULL,
        config_fix TEXT NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('pending_approval', 'approved', 'rejected')),
        proposed_by TEXT NOT NULL,
        approved_by TEXT,
        approved_at TEXT,
        retest_status TEXT NOT NULL CHECK(retest_status IN ('pending', 'resolved', 'remains', 'regression', 'blocked', 'additional_testing_required')) DEFAULT 'pending',
        retest_scan_id TEXT,
        retest_notes TEXT,
        retested_at TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE CASCADE
      );

      ALTER TABLE findings ADD COLUMN validation_tier TEXT NOT NULL DEFAULT 'not_verified';
      ALTER TABLE findings ADD COLUMN cwe_id TEXT;
      ALTER TABLE findings ADD COLUMN owasp_category TEXT;

      ALTER TABLE ai_providers ADD COLUMN role TEXT NOT NULL DEFAULT 'primary';
      ALTER TABLE ai_providers ADD COLUMN rate_limit_rpm INTEGER NOT NULL DEFAULT 60;
      ALTER TABLE ai_providers ADD COLUMN request_count INTEGER NOT NULL DEFAULT 0;
      ALTER TABLE ai_providers ADD COLUMN tokens_used INTEGER NOT NULL DEFAULT 0;

      CREATE INDEX IF NOT EXISTS idx_ai_assessments_eng ON ai_assessments(engagement_id, status);
      CREATE INDEX IF NOT EXISTS idx_ai_agent_tasks_assess ON ai_agent_tasks(assessment_id, status);
      CREATE INDEX IF NOT EXISTS idx_remediation_finding ON remediation_proposals(finding_id, status);
    `,
  },
  {
    version: 8,
    name: '008_ai_soc_threat_detection',
    sql: `
      CREATE TABLE IF NOT EXISTS soc_collectors (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        source_type TEXT NOT NULL,
        transport TEXT NOT NULL CHECK(transport IN ('api_push', 'syslog_ingest', 'file_import', 'local_agent', 'edr_webhook')),
        endpoint_or_path TEXT NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('OPERATIONAL', 'DEGRADED', 'OFFLINE', 'NOT CONFIGURED', 'ERROR')),
        eps REAL NOT NULL DEFAULT 0,
        ingested_count INTEGER NOT NULL DEFAULT 0,
        error_count INTEGER NOT NULL DEFAULT 0,
        last_event_at TEXT,
        last_error TEXT,
        config_json TEXT NOT NULL DEFAULT '{}',
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS soc_events (
        id TEXT PRIMARY KEY,
        collector_id TEXT,
        engagement_id TEXT,
        asset_id TEXT,
        source_type TEXT NOT NULL,
        event_format TEXT NOT NULL,
        raw_log TEXT NOT NULL,
        raw_hash_sha256 TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        severity TEXT NOT NULL CHECK(severity IN ('critical', 'high', 'medium', 'low', 'info')),
        host TEXT,
        user_name TEXT,
        src_ip TEXT,
        dst_ip TEXT,
        dst_port INTEGER,
        domain TEXT,
        url TEXT,
        process_name TEXT,
        command_line TEXT,
        parent_process TEXT,
        action TEXT,
        outcome TEXT,
        category TEXT NOT NULL,
        mitre_tactic TEXT,
        mitre_technique TEXT,
        ioc_matches_json TEXT NOT NULL DEFAULT '[]',
        normalized_json TEXT NOT NULL DEFAULT '{}',
        is_test_data INTEGER NOT NULL DEFAULT 0,
        retention_expires_at TEXT NOT NULL,
        ingested_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_soc_events_ts ON soc_events(timestamp);
      CREATE INDEX IF NOT EXISTS idx_soc_events_host ON soc_events(host);
      CREATE INDEX IF NOT EXISTS idx_soc_events_user ON soc_events(user_name);
      CREATE INDEX IF NOT EXISTS idx_soc_events_src_ip ON soc_events(src_ip);
      CREATE INDEX IF NOT EXISTS idx_soc_events_mitre ON soc_events(mitre_technique);
      CREATE INDEX IF NOT EXISTS idx_soc_events_cat ON soc_events(category);

      CREATE TABLE IF NOT EXISTS soc_detection_rules (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        description TEXT NOT NULL,
        category TEXT NOT NULL,
        severity TEXT NOT NULL CHECK(severity IN ('critical', 'high', 'medium', 'low', 'info')),
        logic_type TEXT NOT NULL CHECK(logic_type IN ('pattern', 'threshold', 'correlation', 'uba', 'ioc')),
        pattern_json TEXT NOT NULL DEFAULT '{}',
        correlation_window_sec INTEGER NOT NULL DEFAULT 300,
        threshold_count INTEGER NOT NULL DEFAULT 1,
        mitre_tactic TEXT NOT NULL,
        mitre_technique TEXT NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 1,
        hit_count INTEGER NOT NULL DEFAULT 0,
        last_triggered_at TEXT,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS soc_alerts (
        id TEXT PRIMARY KEY,
        rule_id TEXT,
        collector_id TEXT,
        asset_id TEXT,
        title TEXT NOT NULL,
        description TEXT NOT NULL,
        severity TEXT NOT NULL CHECK(severity IN ('critical', 'high', 'medium', 'low', 'info')),
        confidence TEXT NOT NULL CHECK(confidence IN ('confirmed', 'firm', 'tentative')),
        verification_tier TEXT NOT NULL CHECK(verification_tier IN ('confirmed', 'suspicious_indicator', 'unverified_hypothesis')),
        status TEXT NOT NULL CHECK(status IN ('new', 'triaged', 'investigating', 'escalated', 'resolved', 'false_positive')),
        mitre_tactic TEXT,
        mitre_technique TEXT,
        host TEXT,
        user_name TEXT,
        src_ip TEXT,
        event_ids_json TEXT NOT NULL DEFAULT '[]',
        linked_finding_ids_json TEXT NOT NULL DEFAULT '[]',
        ioc_ids_json TEXT NOT NULL DEFAULT '[]',
        incident_id TEXT,
        assigned_to TEXT,
        ai_triage_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_soc_alerts_status ON soc_alerts(status, severity);
      CREATE INDEX IF NOT EXISTS idx_soc_alerts_inc ON soc_alerts(incident_id);

      CREATE TABLE IF NOT EXISTS soc_iocs (
        id TEXT PRIMARY KEY,
        indicator_type TEXT NOT NULL CHECK(indicator_type IN ('ip', 'domain', 'url', 'sha256', 'md5', 'sha1', 'malware_family')),
        value TEXT NOT NULL,
        threat_family TEXT NOT NULL,
        severity TEXT NOT NULL CHECK(severity IN ('critical', 'high', 'medium', 'low', 'info')),
        confidence_score INTEGER NOT NULL DEFAULT 75,
        status TEXT NOT NULL CHECK(status IN ('active', 'expired', 'false_positive')) DEFAULT 'active',
        source TEXT NOT NULL,
        tags_json TEXT NOT NULL DEFAULT '[]',
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        hit_count INTEGER NOT NULL DEFAULT 0,
        notes TEXT NOT NULL DEFAULT '',
        UNIQUE(indicator_type, value)
      );

      CREATE INDEX IF NOT EXISTS idx_soc_iocs_val ON soc_iocs(value);

      CREATE TABLE IF NOT EXISTS soc_incidents (
        id TEXT PRIMARY KEY,
        title TEXT NOT NULL,
        summary TEXT NOT NULL,
        severity TEXT NOT NULL CHECK(severity IN ('critical', 'high', 'medium', 'low', 'info')),
        status TEXT NOT NULL CHECK(status IN ('new', 'investigating', 'contained', 'eradicated', 'recovered', 'closed')),
        priority TEXT NOT NULL CHECK(priority IN ('p1', 'p2', 'p3', 'p4')),
        assigned_to TEXT,
        affected_hosts_json TEXT NOT NULL DEFAULT '[]',
        affected_users_json TEXT NOT NULL DEFAULT '[]',
        mitre_techniques_json TEXT NOT NULL DEFAULT '[]',
        alert_ids_json TEXT NOT NULL DEFAULT '[]',
        linked_finding_ids_json TEXT NOT NULL DEFAULT '[]',
        timeline_json TEXT NOT NULL DEFAULT '[]',
        evidence_hashes_json TEXT NOT NULL DEFAULT '[]',
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        closed_at TEXT
      );

      CREATE TABLE IF NOT EXISTS soc_response_actions (
        id TEXT PRIMARY KEY,
        incident_id TEXT,
        alert_id TEXT,
        action_type TEXT NOT NULL CHECK(action_type IN ('endpoint_isolation', 'account_disabling', 'ip_blocking', 'firewall_rule_change', 'process_termination', 'network_containment')),
        target_entity TEXT NOT NULL,
        parameters_json TEXT NOT NULL DEFAULT '{}',
        execution_mode TEXT NOT NULL CHECK(execution_mode IN ('dry_run', 'controlled_local', 'external_connector')),
        dry_run INTEGER NOT NULL DEFAULT 1,
        status TEXT NOT NULL CHECK(status IN ('pending_approval', 'approved', 'rejected', 'executed', 'simulated', 'blocked_no_connector', 'rolled_back', 'failed')),
        approval_id TEXT,
        requested_by TEXT NOT NULL,
        approved_by TEXT,
        rollback_plan TEXT NOT NULL,
        rollback_status TEXT NOT NULL CHECK(rollback_status IN ('not_needed', 'available', 'rolled_back')) DEFAULT 'available',
        result_notes TEXT,
        executed_at TEXT,
        rolled_back_at TEXT,
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_soc_response_status ON soc_response_actions(status, incident_id);

      CREATE TABLE IF NOT EXISTS soc_hunting_queries (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        description TEXT NOT NULL,
        filter_json TEXT NOT NULL DEFAULT '{}',
        created_by TEXT NOT NULL,
        last_run_at TEXT,
        last_hit_count INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS soc_forensic_artifacts (
        id TEXT PRIMARY KEY,
        incident_id TEXT,
        artifact_type TEXT NOT NULL CHECK(artifact_type IN ('windows_event_log', 'linux_log', 'process_tree', 'auth_record', 'network_flow', 'file_hash', 'timeline_package')),
        title TEXT NOT NULL,
        source_host TEXT NOT NULL,
        content_excerpt TEXT NOT NULL,
        metadata_json TEXT NOT NULL DEFAULT '{}',
        sha256_hash TEXT NOT NULL,
        custody_log_json TEXT NOT NULL DEFAULT '[]',
        collected_by TEXT NOT NULL,
        collected_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS soc_ai_investigations (
        id TEXT PRIMARY KEY,
        agent_id TEXT NOT NULL,
        agent_name TEXT NOT NULL,
        target_type TEXT NOT NULL CHECK(target_type IN ('alert', 'incident', 'hunt', 'event_batch', 'forensics')),
        target_id TEXT NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('completed', 'failed')),
        summary TEXT NOT NULL,
        conclusions_json TEXT NOT NULL DEFAULT '[]',
        cited_event_ids_json TEXT NOT NULL DEFAULT '[]',
        cited_evidence_ids_json TEXT NOT NULL DEFAULT '[]',
        mitre_mappings_json TEXT NOT NULL DEFAULT '[]',
        recommended_actions_json TEXT NOT NULL DEFAULT '[]',
        provider_used TEXT,
        is_deterministic_fallback INTEGER NOT NULL DEFAULT 1,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
    `,
  },
  {
    version: 9,
    name: '009_awm_intelligence_multi_tenant_gov_telecom_geo',
    sql: `
      ALTER TABLE users ADD COLUMN account_category TEXT NOT NULL DEFAULT 'enterprise';
      ALTER TABLE users ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org-default-enterprise';
      ALTER TABLE users ADD COLUMN department_id TEXT;
      ALTER TABLE users ADD COLUMN account_status TEXT NOT NULL DEFAULT 'active';
      ALTER TABLE users ADD COLUMN granular_role TEXT;
      ALTER TABLE users ADD COLUMN custom_permissions_json TEXT NOT NULL DEFAULT '[]';
      ALTER TABLE users ADD COLUMN verified_by TEXT;
      ALTER TABLE users ADD COLUMN verified_at TEXT;

      CREATE TABLE IF NOT EXISTS organizations (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        category TEXT NOT NULL CHECK(category IN ('personal', 'enterprise', 'government')),
        verification_status TEXT NOT NULL CHECK(verification_status IN ('pending', 'verified', 'rejected', 'suspended')) DEFAULT 'pending',
        verified_by TEXT,
        verified_at TEXT,
        deployment_mode TEXT NOT NULL CHECK(deployment_mode IN ('on_premises', 'private_cloud', 'hybrid', 'restricted_network')) DEFAULT 'private_cloud',
        enabled_modules_json TEXT NOT NULL DEFAULT '[]',
        retention_days INTEGER NOT NULL DEFAULT 90,
        classification_default TEXT NOT NULL DEFAULT 'INTERNAL',
        security_policies_json TEXT NOT NULL DEFAULT '{}',
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS government_departments (
        id TEXT PRIMARY KEY,
        institution_id TEXT NOT NULL,
        name TEXT NOT NULL,
        department_type TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        admin_email TEXT,
        status TEXT NOT NULL CHECK(status IN ('active', 'inactive')) DEFAULT 'active',
        enabled_modules_json TEXT NOT NULL DEFAULT '[]',
        access_restrictions_json TEXT NOT NULL DEFAULT '{}',
        policy_notes TEXT NOT NULL DEFAULT '',
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (institution_id) REFERENCES organizations(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS custom_roles (
        id TEXT PRIMARY KEY,
        organization_id TEXT,
        category TEXT NOT NULL CHECK(category IN ('personal', 'enterprise', 'government', 'platform')),
        name TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        base_role TEXT NOT NULL CHECK(base_role IN ('admin', 'lead_analyst', 'analyst', 'viewer')),
        permissions_json TEXT NOT NULL DEFAULT '[]',
        is_system INTEGER NOT NULL DEFAULT 0,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS investigation_cases (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        department_id TEXT,
        account_category TEXT NOT NULL CHECK(account_category IN ('personal', 'enterprise', 'government')),
        case_number TEXT NOT NULL,
        title TEXT NOT NULL,
        purpose TEXT NOT NULL,
        legal_auth_reference TEXT,
        classification_label TEXT NOT NULL DEFAULT 'INTERNAL',
        restricted INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL CHECK(status IN ('open', 'active', 'under_review', 'approved', 'closed', 'archived')) DEFAULT 'open',
        lead_investigator TEXT NOT NULL,
        supervisor_email TEXT,
        assigned_users_json TEXT NOT NULL DEFAULT '[]',
        shared_departments_json TEXT NOT NULL DEFAULT '[]',
        evidence_ids_json TEXT NOT NULL DEFAULT '[]',
        summary TEXT NOT NULL DEFAULT '',
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS intelligence_runs (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        department_id TEXT,
        account_category TEXT NOT NULL CHECK(account_category IN ('personal', 'enterprise', 'government')),
        case_id TEXT,
        prompt TEXT NOT NULL,
        target_input TEXT NOT NULL,
        classified_target_type TEXT NOT NULL,
        selected_engines_json TEXT NOT NULL DEFAULT '[]',
        plan_json TEXT NOT NULL DEFAULT '{}',
        executed_engines_json TEXT NOT NULL DEFAULT '[]',
        findings_summary_json TEXT NOT NULL DEFAULT '[]',
        limitations_json TEXT NOT NULL DEFAULT '[]',
        unavailable_integrations_json TEXT NOT NULL DEFAULT '[]',
        report_markdown TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL CHECK(status IN ('planned', 'running', 'completed', 'stopped', 'failed')) DEFAULT 'planned',
        ai_provider_used TEXT,
        is_deterministic_fallback INTEGER NOT NULL DEFAULT 1,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        completed_at TEXT
      );

      CREATE TABLE IF NOT EXISTS intelligence_entities (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        department_id TEXT,
        case_id TEXT,
        run_id TEXT,
        entity_type TEXT NOT NULL,
        entity_value TEXT NOT NULL,
        confidence_tier TEXT NOT NULL CHECK(confidence_tier IN ('sourced_fact', 'inferred_relationship', 'unverified_hypothesis')),
        source_engine TEXT NOT NULL,
        attributes_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS intelligence_relationships (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        case_id TEXT,
        source_entity_id TEXT NOT NULL,
        target_entity_id TEXT NOT NULL,
        relation_type TEXT NOT NULL,
        confidence_tier TEXT NOT NULL CHECK(confidence_tier IN ('sourced_fact', 'inferred_relationship', 'unverified_hypothesis')),
        evidence_ref TEXT,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS osint_investigations (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        department_id TEXT,
        case_id TEXT,
        subject_type TEXT NOT NULL CHECK(subject_type IN ('person_public', 'organization', 'business', 'domain_footprint')),
        subject_query TEXT NOT NULL,
        purpose TEXT NOT NULL,
        authorization_ref TEXT NOT NULL,
        sourced_facts_json TEXT NOT NULL DEFAULT '[]',
        inferred_relationships_json TEXT NOT NULL DEFAULT '[]',
        sources_json TEXT NOT NULL DEFAULT '[]',
        status TEXT NOT NULL CHECK(status IN ('completed', 'blocked_policy', 'failed')),
        notes TEXT NOT NULL DEFAULT '',
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS provider_integrations (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        provider_domain TEXT NOT NULL CHECK(provider_domain IN ('telecom', 'geospatial', 'osint', 'edr_soar', 'threat_intel')),
        name TEXT NOT NULL,
        endpoint_url TEXT,
        auth_scheme TEXT NOT NULL DEFAULT 'bearer_token',
        encrypted_secret_json TEXT,
        has_credentials INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL CHECK(status IN ('OPERATIONAL', 'BLOCKED', 'NOT CONFIGURED', 'DISABLED')) DEFAULT 'NOT CONFIGURED',
        last_checked_at TEXT,
        status_message TEXT NOT NULL DEFAULT '',
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS telecom_cases (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        department_id TEXT,
        case_id TEXT,
        phone_number_or_imsi TEXT NOT NULL,
        carrier_name TEXT NOT NULL,
        request_type TEXT NOT NULL CHECK(request_type IN ('subscriber_metadata_import', 'official_data_request', 'cell_site_record_import')),
        legal_auth_reference TEXT NOT NULL,
        purpose TEXT NOT NULL,
        approval_status TEXT NOT NULL CHECK(approval_status IN ('pending_supervisor_approval', 'approved', 'rejected', 'blocked_no_provider')) DEFAULT 'pending_supervisor_approval',
        supervisor_email TEXT,
        provider_id TEXT,
        is_synthetic_fixture INTEGER NOT NULL DEFAULT 0,
        imported_records_json TEXT NOT NULL DEFAULT '[]',
        timeline_json TEXT NOT NULL DEFAULT '[]',
        evidence_sha256 TEXT,
        status_banner TEXT NOT NULL DEFAULT 'BLOCKED — AUTHORIZED TELECOM PROVIDER INTEGRATION NOT CONFIGURED.',
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS geo_consent_sessions (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        department_id TEXT,
        case_id TEXT,
        subject_label TEXT NOT NULL,
        consent_token TEXT NOT NULL UNIQUE,
        consent_basis TEXT NOT NULL CHECK(consent_basis IN ('explicit_device_consent', 'government_legal_authorization')),
        legal_auth_reference TEXT,
        device_permission_verified INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL CHECK(status IN ('active', 'revoked', 'expired')) DEFAULT 'active',
        expires_at TEXT NOT NULL,
        revoked_at TEXT,
        revoked_by TEXT,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS geo_location_records (
        id TEXT PRIMARY KEY,
        session_id TEXT NOT NULL,
        organization_id TEXT NOT NULL,
        latitude REAL NOT NULL,
        longitude REAL NOT NULL,
        accuracy_meters REAL NOT NULL DEFAULT 10,
        altitude_meters REAL,
        source_provenance TEXT NOT NULL,
        is_synthetic_fixture INTEGER NOT NULL DEFAULT 0,
        recorded_at TEXT NOT NULL,
        ingested_at TEXT NOT NULL,
        FOREIGN KEY (session_id) REFERENCES geo_consent_sessions(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS evidence_access_logs (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        department_id TEXT,
        case_id TEXT,
        evidence_id TEXT NOT NULL,
        evidence_kind TEXT NOT NULL,
        actor_email TEXT NOT NULL,
        action TEXT NOT NULL CHECK(action IN ('VIEW', 'VERIFY', 'EXPORT', 'SHARE')),
        reason TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS retention_policies (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        department_id TEXT,
        resource_domain TEXT NOT NULL,
        retain_days INTEGER NOT NULL DEFAULT 90,
        updated_by TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_users_org_dept ON users(organization_id, department_id);
      CREATE INDEX IF NOT EXISTS idx_gov_depts_inst ON government_departments(institution_id, status);
      CREATE INDEX IF NOT EXISTS idx_inv_cases_org_dept ON investigation_cases(organization_id, department_id);
      CREATE INDEX IF NOT EXISTS idx_intel_runs_org ON intelligence_runs(organization_id, status);
      CREATE INDEX IF NOT EXISTS idx_telecom_cases_org ON telecom_cases(organization_id, approval_status);
      CREATE INDEX IF NOT EXISTS idx_geo_sessions_org ON geo_consent_sessions(organization_id, status);
      CREATE INDEX IF NOT EXISTS idx_evidence_access_case ON evidence_access_logs(case_id, created_at);
    `,
  },
  {
    version: 10,
    name: '010_phase1_iam_multi_tenant_isolation',
    sql: `
      -- 1. User email verification fields & session active org/dept switching context
      ALTER TABLE users ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 0;
      ALTER TABLE users ADD COLUMN email_verified_at TEXT;

      UPDATE users
      SET email_verified = 1,
          email_verified_at = COALESCE(verified_at, created_at)
      WHERE account_status IN ('active', 'APPROVED');

      ALTER TABLE sessions ADD COLUMN active_organization_id TEXT;
      ALTER TABLE sessions ADD COLUMN active_department_id TEXT;

      UPDATE sessions
      SET active_organization_id = (SELECT u.organization_id FROM users u WHERE u.id = sessions.user_id),
          active_department_id = (SELECT u.department_id FROM users u WHERE u.id = sessions.user_id);

      -- 2. New Phase 1/2 IAM, Membership, Invitation, Verification & Contact tables
      CREATE TABLE IF NOT EXISTS tenant_memberships (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        organization_id TEXT NOT NULL,
        role TEXT NOT NULL CHECK(role IN ('admin', 'lead_analyst', 'analyst', 'viewer')),
        granular_role TEXT,
        status TEXT NOT NULL CHECK(status IN ('active', 'pending', 'suspended', 'revoked')) DEFAULT 'pending',
        is_default INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE(user_id, organization_id),
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
        FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS department_memberships (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        organization_id TEXT NOT NULL,
        department_id TEXT NOT NULL,
        department_role TEXT NOT NULL CHECK(department_role IN ('dept_admin', 'dept_lead', 'dept_analyst', 'dept_auditor', 'dept_viewer')) DEFAULT 'dept_analyst',
        status TEXT NOT NULL CHECK(status IN ('active', 'pending', 'suspended', 'revoked')) DEFAULT 'pending',
        is_default INTEGER NOT NULL DEFAULT 0,
        assigned_by TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE(user_id, department_id),
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
        FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE,
        FOREIGN KEY (department_id) REFERENCES government_departments(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS invitations (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        department_id TEXT,
        email TEXT NOT NULL,
        invited_role TEXT NOT NULL CHECK(invited_role IN ('admin', 'lead_analyst', 'analyst', 'viewer')),
        granular_role TEXT,
        department_role TEXT,
        token_hash TEXT NOT NULL UNIQUE,
        invited_by TEXT NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('pending', 'accepted', 'revoked', 'expired')) DEFAULT 'pending',
        expires_at TEXT NOT NULL,
        accepted_by TEXT,
        accepted_at TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS registration_applications (
        id TEXT PRIMARY KEY,
        application_ref TEXT NOT NULL UNIQUE,
        user_id TEXT NOT NULL,
        email TEXT NOT NULL,
        name TEXT NOT NULL,
        account_category TEXT NOT NULL CHECK(account_category IN ('personal', 'enterprise', 'government')),
        registration_mode TEXT NOT NULL CHECK(registration_mode IN ('create_personal', 'create_enterprise', 'create_government', 'accept_invitation')),
        organization_id TEXT,
        requested_org_name TEXT,
        requested_org_domain TEXT,
        requested_department_name TEXT,
        requested_department_type TEXT,
        department_id TEXT,
        invitation_id TEXT,
        email_verified INTEGER NOT NULL DEFAULT 0,
        email_verified_at TEXT,
        status TEXT NOT NULL,
        reviewer_email TEXT,
        review_notes TEXT NOT NULL DEFAULT '',
        reviewed_at TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS email_verification_tokens (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        application_id TEXT,
        email TEXT NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        expires_at TEXT NOT NULL,
        consumed_at TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS organization_verifications (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        submitted_by TEXT NOT NULL,
        org_domain TEXT,
        justification TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL CHECK(status IN ('pending', 'verified', 'rejected', 'suspended')) DEFAULT 'pending',
        reviewer_email TEXT,
        review_notes TEXT NOT NULL DEFAULT '',
        reviewed_at TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS contact_inquiries (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        email TEXT NOT NULL,
        organization TEXT NOT NULL DEFAULT '',
        account_category TEXT NOT NULL DEFAULT 'general',
        subject TEXT NOT NULL,
        message TEXT NOT NULL,
        ip_address TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL CHECK(status IN ('received', 'reviewed', 'closed')) DEFAULT 'received',
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_tenant_memberships_user ON tenant_memberships(user_id, status);
      CREATE INDEX IF NOT EXISTS idx_tenant_memberships_org ON tenant_memberships(organization_id, status);
      CREATE INDEX IF NOT EXISTS idx_dept_memberships_user ON department_memberships(user_id, organization_id, status);
      CREATE INDEX IF NOT EXISTS idx_dept_memberships_dept ON department_memberships(department_id, status);
      CREATE INDEX IF NOT EXISTS idx_invitations_email ON invitations(email, status);
      CREATE INDEX IF NOT EXISTS idx_reg_apps_status ON registration_applications(status, account_category);
      CREATE INDEX IF NOT EXISTS idx_reg_apps_email ON registration_applications(email);
      CREATE INDEX IF NOT EXISTS idx_email_verif_user ON email_verification_tokens(user_id, consumed_at);

      -- 3. Ensure legacy quarantine holding org exists alongside default enterprise org
      INSERT OR IGNORE INTO organizations (
        id, name, category, verification_status, verified_by, verified_at,
        deployment_mode, enabled_modules_json, retention_days, classification_default,
        security_policies_json, created_by, created_at, updated_at
      ) VALUES (
        'org-default-enterprise',
        'AWM Enterprise Security Operations',
        'enterprise',
        'verified',
        'system',
        CURRENT_TIMESTAMP,
        'private_cloud',
        '["overview","intel_center","bug_hunter","soc","web_studio","dast","network","sast","sca","secrets","container","cloud_iac","mobile","findings","kali_desktop","telecom_geo","settings"]',
        90,
        'CONFIDENTIAL',
        '{"requireApprovalForActive":true,"privateOsintOnly":true}',
        'system',
        CURRENT_TIMESTAMP,
        CURRENT_TIMESTAMP
      );

      INSERT OR IGNORE INTO organizations (
        id, name, category, verification_status, verified_by, verified_at,
        deployment_mode, enabled_modules_json, retention_days, classification_default,
        security_policies_json, created_by, created_at, updated_at
      ) VALUES (
        'org-legacy-unassigned',
        'Legacy Pre-Isolation Quarantined Records',
        'enterprise',
        'suspended',
        'migration_v10',
        CURRENT_TIMESTAMP,
        'on_premises',
        '[]',
        365,
        'QUARANTINED_LEGACY',
        '{"quarantinedLegacy":true}',
        'system',
        CURRENT_TIMESTAMP,
        CURRENT_TIMESTAMP
      );

      -- Backfill tenant_memberships and department_memberships for all existing users
      INSERT OR IGNORE INTO tenant_memberships (
        id, user_id, organization_id, role, granular_role, status, is_default, created_at, updated_at
      )
      SELECT
        'tm-' || lower(hex(randomblob(8))),
        u.id,
        COALESCE(NULLIF(u.organization_id, ''), 'org-default-enterprise'),
        u.role,
        u.granular_role,
        CASE
          WHEN u.account_status IN ('active', 'APPROVED') THEN 'active'
          WHEN u.account_status IN ('suspended', 'SUSPENDED', 'rejected', 'REJECTED', 'DISABLED') THEN 'suspended'
          ELSE 'pending'
        END,
        1,
        u.created_at,
        COALESCE(u.verified_at, u.created_at)
      FROM users u;

      INSERT OR IGNORE INTO department_memberships (
        id, user_id, organization_id, department_id, department_role, status, is_default, assigned_by, created_at, updated_at
      )
      SELECT
        'dm-' || lower(hex(randomblob(8))),
        u.id,
        u.organization_id,
        u.department_id,
        CASE
          WHEN u.granular_role IN ('gov_department_admin', 'gov_institution_admin') THEN 'dept_admin'
          WHEN u.role = 'lead_analyst' THEN 'dept_lead'
          WHEN u.granular_role = 'gov_auditor' THEN 'dept_auditor'
          WHEN u.role = 'viewer' THEN 'dept_viewer'
          ELSE 'dept_analyst'
        END,
        CASE
          WHEN u.account_status IN ('active', 'APPROVED') THEN 'active'
          WHEN u.account_status IN ('suspended', 'SUSPENDED', 'rejected', 'REJECTED', 'DISABLED') THEN 'suspended'
          ELSE 'pending'
        END,
        1,
        COALESCE(u.verified_by, 'migration_v10'),
        u.created_at,
        COALESCE(u.verified_at, u.created_at)
      FROM users u
      WHERE u.department_id IS NOT NULL
        AND EXISTS (SELECT 1 FROM government_departments d WHERE d.id = u.department_id);

      -- 4. Add organization_id, department_id, and key_version across legacy operational tables
      ALTER TABLE provider_integrations ADD COLUMN department_id TEXT;
      ALTER TABLE provider_integrations ADD COLUMN key_version INTEGER NOT NULL DEFAULT 1;
      ALTER TABLE intelligence_relationships ADD COLUMN department_id TEXT;
      ALTER TABLE geo_location_records ADD COLUMN department_id TEXT;

      ALTER TABLE assets ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org-legacy-unassigned';
      ALTER TABLE assets ADD COLUMN department_id TEXT;

      ALTER TABLE approvals ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org-legacy-unassigned';
      ALTER TABLE approvals ADD COLUMN department_id TEXT;

      ALTER TABLE scan_jobs ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org-legacy-unassigned';
      ALTER TABLE scan_jobs ADD COLUMN department_id TEXT;

      ALTER TABLE evidence ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org-legacy-unassigned';
      ALTER TABLE evidence ADD COLUMN department_id TEXT;

      ALTER TABLE findings ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org-legacy-unassigned';
      ALTER TABLE findings ADD COLUMN department_id TEXT;

      ALTER TABLE http_history ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org-legacy-unassigned';
      ALTER TABLE http_history ADD COLUMN department_id TEXT;

      ALTER TABLE proxy_queue ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org-legacy-unassigned';
      ALTER TABLE proxy_queue ADD COLUMN department_id TEXT;

      ALTER TABLE oast_tokens ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org-legacy-unassigned';
      ALTER TABLE oast_tokens ADD COLUMN department_id TEXT;

      ALTER TABLE oast_callbacks ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org-legacy-unassigned';
      ALTER TABLE oast_callbacks ADD COLUMN department_id TEXT;

      ALTER TABLE ai_providers ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org-default-enterprise';
      ALTER TABLE ai_providers ADD COLUMN department_id TEXT;

      ALTER TABLE ai_analyses ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org-legacy-unassigned';
      ALTER TABLE ai_analyses ADD COLUMN department_id TEXT;

      ALTER TABLE audit_logs ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org-legacy-unassigned';
      ALTER TABLE audit_logs ADD COLUMN department_id TEXT;

      ALTER TABLE notifications ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org-default-enterprise';
      ALTER TABLE notifications ADD COLUMN department_id TEXT;
      ALTER TABLE notifications ADD COLUMN user_id TEXT;

      ALTER TABLE custom_templates ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org-legacy-unassigned';
      ALTER TABLE custom_templates ADD COLUMN department_id TEXT;

      ALTER TABLE execution_runtimes ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'platform';

      ALTER TABLE engagements ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org-legacy-unassigned';
      ALTER TABLE engagements ADD COLUMN department_id TEXT;

      ALTER TABLE terminal_sessions ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org-legacy-unassigned';
      ALTER TABLE terminal_sessions ADD COLUMN department_id TEXT;

      ALTER TABLE terminal_executions ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org-legacy-unassigned';
      ALTER TABLE terminal_executions ADD COLUMN department_id TEXT;

      ALTER TABLE discovered_assets ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org-legacy-unassigned';
      ALTER TABLE discovered_assets ADD COLUMN department_id TEXT;

      ALTER TABLE attack_paths ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org-legacy-unassigned';
      ALTER TABLE attack_paths ADD COLUMN department_id TEXT;

      ALTER TABLE desktop_sessions ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org-legacy-unassigned';
      ALTER TABLE desktop_sessions ADD COLUMN department_id TEXT;

      ALTER TABLE desktop_ws_tickets ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org-legacy-unassigned';
      ALTER TABLE desktop_ws_tickets ADD COLUMN department_id TEXT;

      ALTER TABLE ai_assessments ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org-legacy-unassigned';
      ALTER TABLE ai_assessments ADD COLUMN department_id TEXT;

      ALTER TABLE ai_agent_tasks ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org-legacy-unassigned';
      ALTER TABLE ai_agent_tasks ADD COLUMN department_id TEXT;

      ALTER TABLE remediation_proposals ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org-legacy-unassigned';
      ALTER TABLE remediation_proposals ADD COLUMN department_id TEXT;

      ALTER TABLE soc_collectors ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org-legacy-unassigned';
      ALTER TABLE soc_collectors ADD COLUMN department_id TEXT;

      ALTER TABLE soc_events ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org-legacy-unassigned';
      ALTER TABLE soc_events ADD COLUMN department_id TEXT;

      ALTER TABLE soc_detection_rules ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'platform';
      ALTER TABLE soc_detection_rules ADD COLUMN department_id TEXT;

      ALTER TABLE soc_alerts ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org-legacy-unassigned';
      ALTER TABLE soc_alerts ADD COLUMN department_id TEXT;

      ALTER TABLE soc_iocs ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org-default-enterprise';
      ALTER TABLE soc_iocs ADD COLUMN department_id TEXT;

      ALTER TABLE soc_incidents ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org-legacy-unassigned';
      ALTER TABLE soc_incidents ADD COLUMN department_id TEXT;

      ALTER TABLE soc_response_actions ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org-legacy-unassigned';
      ALTER TABLE soc_response_actions ADD COLUMN department_id TEXT;

      ALTER TABLE soc_hunting_queries ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org-legacy-unassigned';
      ALTER TABLE soc_hunting_queries ADD COLUMN department_id TEXT;

      ALTER TABLE soc_forensic_artifacts ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org-legacy-unassigned';
      ALTER TABLE soc_forensic_artifacts ADD COLUMN department_id TEXT;

      ALTER TABLE soc_ai_investigations ADD COLUMN organization_id TEXT NOT NULL DEFAULT 'org-legacy-unassigned';
      ALTER TABLE soc_ai_investigations ADD COLUMN department_id TEXT;

      -- 5. Deterministic non-destructive backfill of existing rows
      UPDATE ai_providers SET organization_id = 'platform' WHERE id = 'provider-gemini-default';
      UPDATE assets SET organization_id = 'org-default-enterprise' WHERE id = 'asset-local-fixture';
      UPDATE engagements SET organization_id = 'org-default-enterprise' WHERE id = 'engagement-local-lab' OR created_by = 'system';
      UPDATE execution_runtimes SET organization_id = 'platform' WHERE created_by = 'system';
      UPDATE execution_runtimes
      SET organization_id = COALESCE((SELECT u.organization_id FROM users u WHERE u.email = execution_runtimes.created_by LIMIT 1), 'org-legacy-unassigned')
      WHERE created_by != 'system';

      UPDATE assets
      SET organization_id = COALESCE((SELECT u.organization_id FROM users u WHERE u.email = assets.owner LIMIT 1), assets.organization_id),
          department_id = COALESCE((SELECT u.department_id FROM users u WHERE u.email = assets.owner LIMIT 1), assets.department_id)
      WHERE id != 'asset-local-fixture';

      UPDATE engagements
      SET organization_id = COALESCE((SELECT u.organization_id FROM users u WHERE u.email = engagements.created_by LIMIT 1), engagements.organization_id),
          department_id = COALESCE((SELECT u.department_id FROM users u WHERE u.email = engagements.created_by LIMIT 1), engagements.department_id)
      WHERE created_by != 'system';

      UPDATE approvals
      SET organization_id = COALESCE((SELECT a.organization_id FROM assets a WHERE a.id = approvals.asset_id LIMIT 1), (SELECT u.organization_id FROM users u WHERE u.email = approvals.requested_by LIMIT 1), 'org-legacy-unassigned'),
          department_id = COALESCE((SELECT a.department_id FROM assets a WHERE a.id = approvals.asset_id LIMIT 1), (SELECT u.department_id FROM users u WHERE u.email = approvals.requested_by LIMIT 1));

      UPDATE scan_jobs
      SET organization_id = COALESCE(
            (SELECT a.organization_id FROM assets a WHERE a.id = scan_jobs.asset_id LIMIT 1),
            (SELECT e.organization_id FROM engagements e WHERE e.id = scan_jobs.engagement_id LIMIT 1),
            (SELECT u.organization_id FROM users u WHERE u.email = scan_jobs.started_by LIMIT 1),
            'org-legacy-unassigned'
          ),
          department_id = COALESCE(
            (SELECT a.department_id FROM assets a WHERE a.id = scan_jobs.asset_id LIMIT 1),
            (SELECT e.department_id FROM engagements e WHERE e.id = scan_jobs.engagement_id LIMIT 1),
            (SELECT u.department_id FROM users u WHERE u.email = scan_jobs.started_by LIMIT 1)
          );

      UPDATE evidence
      SET organization_id = COALESCE((SELECT s.organization_id FROM scan_jobs s WHERE s.id = evidence.scan_id LIMIT 1), 'org-legacy-unassigned'),
          department_id = (SELECT s.department_id FROM scan_jobs s WHERE s.id = evidence.scan_id LIMIT 1);

      UPDATE findings
      SET organization_id = COALESCE((SELECT s.organization_id FROM scan_jobs s WHERE s.id = findings.scan_id LIMIT 1), 'org-legacy-unassigned'),
          department_id = (SELECT s.department_id FROM scan_jobs s WHERE s.id = findings.scan_id LIMIT 1);

      UPDATE http_history
      SET organization_id = COALESCE(
            (SELECT a.organization_id FROM assets a WHERE a.id = http_history.asset_id LIMIT 1),
            (SELECT s.organization_id FROM scan_jobs s WHERE s.id = http_history.scan_id LIMIT 1),
            (SELECT e.organization_id FROM engagements e WHERE e.id = http_history.engagement_id LIMIT 1),
            'org-legacy-unassigned'
          ),
          department_id = COALESCE(
            (SELECT a.department_id FROM assets a WHERE a.id = http_history.asset_id LIMIT 1),
            (SELECT s.department_id FROM scan_jobs s WHERE s.id = http_history.scan_id LIMIT 1)
          );

      UPDATE proxy_queue
      SET organization_id = COALESCE(
            (SELECT a.organization_id FROM assets a WHERE a.id = proxy_queue.asset_id LIMIT 1),
            (SELECT e.organization_id FROM engagements e WHERE e.id = proxy_queue.engagement_id LIMIT 1),
            'org-legacy-unassigned'
          ),
          department_id = (SELECT a.department_id FROM assets a WHERE a.id = proxy_queue.asset_id LIMIT 1);

      UPDATE oast_tokens
      SET organization_id = COALESCE(
            (SELECT u.organization_id FROM users u WHERE u.email = oast_tokens.created_by LIMIT 1),
            (SELECT s.organization_id FROM scan_jobs s WHERE s.id = oast_tokens.scan_id LIMIT 1),
            'org-legacy-unassigned'
          ),
          department_id = (SELECT u.department_id FROM users u WHERE u.email = oast_tokens.created_by LIMIT 1);

      UPDATE oast_callbacks
      SET organization_id = COALESCE((SELECT t.organization_id FROM oast_tokens t WHERE t.token = oast_callbacks.token LIMIT 1), 'org-legacy-unassigned'),
          department_id = (SELECT t.department_id FROM oast_tokens t WHERE t.token = oast_callbacks.token LIMIT 1);

      UPDATE ai_analyses
      SET organization_id = COALESCE((SELECT u.organization_id FROM users u WHERE u.email = ai_analyses.created_by LIMIT 1), 'org-legacy-unassigned'),
          department_id = (SELECT u.department_id FROM users u WHERE u.email = ai_analyses.created_by LIMIT 1);

      UPDATE audit_logs
      SET organization_id = COALESCE((SELECT u.organization_id FROM users u WHERE u.id = audit_logs.user_id OR u.email = audit_logs.user_email LIMIT 1), 'org-default-enterprise'),
          department_id = (SELECT u.department_id FROM users u WHERE u.id = audit_logs.user_id OR u.email = audit_logs.user_email LIMIT 1);

      UPDATE custom_templates
      SET organization_id = COALESCE((SELECT u.organization_id FROM users u WHERE u.email = custom_templates.created_by LIMIT 1), 'org-legacy-unassigned'),
          department_id = (SELECT u.department_id FROM users u WHERE u.email = custom_templates.created_by LIMIT 1);

      UPDATE terminal_sessions
      SET organization_id = COALESCE((SELECT e.organization_id FROM engagements e WHERE e.id = terminal_sessions.engagement_id LIMIT 1), (SELECT u.organization_id FROM users u WHERE u.email = terminal_sessions.created_by LIMIT 1), 'org-legacy-unassigned'),
          department_id = (SELECT u.department_id FROM users u WHERE u.email = terminal_sessions.created_by LIMIT 1);

      UPDATE terminal_executions
      SET organization_id = COALESCE((SELECT ts.organization_id FROM terminal_sessions ts WHERE ts.id = terminal_executions.session_id LIMIT 1), (SELECT u.organization_id FROM users u WHERE u.email = terminal_executions.user_email LIMIT 1), 'org-legacy-unassigned'),
          department_id = (SELECT ts.department_id FROM terminal_sessions ts WHERE ts.id = terminal_executions.session_id LIMIT 1);

      UPDATE discovered_assets
      SET organization_id = COALESCE((SELECT e.organization_id FROM engagements e WHERE e.id = discovered_assets.engagement_id LIMIT 1), 'org-legacy-unassigned'),
          department_id = (SELECT e.department_id FROM engagements e WHERE e.id = discovered_assets.engagement_id LIMIT 1);

      UPDATE attack_paths
      SET organization_id = COALESCE((SELECT e.organization_id FROM engagements e WHERE e.id = attack_paths.engagement_id LIMIT 1), (SELECT u.organization_id FROM users u WHERE u.email = attack_paths.created_by LIMIT 1), 'org-legacy-unassigned'),
          department_id = (SELECT e.department_id FROM engagements e WHERE e.id = attack_paths.engagement_id LIMIT 1);

      UPDATE desktop_sessions
      SET organization_id = COALESCE((SELECT e.organization_id FROM engagements e WHERE e.id = desktop_sessions.engagement_id LIMIT 1), (SELECT u.organization_id FROM users u WHERE u.email = desktop_sessions.created_by LIMIT 1), 'org-legacy-unassigned'),
          department_id = (SELECT u.department_id FROM users u WHERE u.email = desktop_sessions.created_by LIMIT 1);

      UPDATE desktop_ws_tickets
      SET organization_id = COALESCE((SELECT u.organization_id FROM users u WHERE u.id = desktop_ws_tickets.user_id LIMIT 1), 'org-legacy-unassigned'),
          department_id = (SELECT u.department_id FROM users u WHERE u.id = desktop_ws_tickets.user_id LIMIT 1);

      UPDATE ai_assessments
      SET organization_id = COALESCE((SELECT e.organization_id FROM engagements e WHERE e.id = ai_assessments.engagement_id LIMIT 1), (SELECT u.organization_id FROM users u WHERE u.email = ai_assessments.started_by LIMIT 1), 'org-legacy-unassigned'),
          department_id = (SELECT u.department_id FROM users u WHERE u.email = ai_assessments.started_by LIMIT 1);

      UPDATE ai_agent_tasks
      SET organization_id = COALESCE((SELECT a.organization_id FROM ai_assessments a WHERE a.id = ai_agent_tasks.assessment_id LIMIT 1), 'org-legacy-unassigned'),
          department_id = (SELECT a.department_id FROM ai_assessments a WHERE a.id = ai_agent_tasks.assessment_id LIMIT 1);

      UPDATE remediation_proposals
      SET organization_id = COALESCE((SELECT f.organization_id FROM findings f WHERE f.id = remediation_proposals.finding_id LIMIT 1), (SELECT u.organization_id FROM users u WHERE u.email = remediation_proposals.proposed_by LIMIT 1), 'org-legacy-unassigned'),
          department_id = (SELECT f.department_id FROM findings f WHERE f.id = remediation_proposals.finding_id LIMIT 1);

      UPDATE soc_collectors
      SET organization_id = 'platform'
      WHERE id = 'collector-api-default' OR created_by = 'system';

      UPDATE soc_collectors
      SET organization_id = COALESCE((SELECT u.organization_id FROM users u WHERE u.email = soc_collectors.created_by LIMIT 1), 'org-legacy-unassigned'),
          department_id = (SELECT u.department_id FROM users u WHERE u.email = soc_collectors.created_by LIMIT 1)
      WHERE id != 'collector-api-default' AND created_by != 'system';

      UPDATE soc_iocs SET organization_id = 'platform' WHERE source = 'curated_offline_intel';

      UPDATE soc_events
      SET organization_id = COALESCE(
            (SELECT c.organization_id FROM soc_collectors c WHERE c.id = soc_events.collector_id LIMIT 1),
            (SELECT e.organization_id FROM engagements e WHERE e.id = soc_events.engagement_id LIMIT 1),
            (SELECT a.organization_id FROM assets a WHERE a.id = soc_events.asset_id LIMIT 1),
            'org-legacy-unassigned'
          ),
          department_id = COALESCE(
            (SELECT c.department_id FROM soc_collectors c WHERE c.id = soc_events.collector_id LIMIT 1),
            (SELECT e.department_id FROM engagements e WHERE e.id = soc_events.engagement_id LIMIT 1)
          );

      UPDATE soc_alerts
      SET organization_id = COALESCE((SELECT c.organization_id FROM soc_collectors c WHERE c.id = soc_alerts.collector_id LIMIT 1), (SELECT a.organization_id FROM assets a WHERE a.id = soc_alerts.asset_id LIMIT 1), 'org-legacy-unassigned'),
          department_id = (SELECT c.department_id FROM soc_collectors c WHERE c.id = soc_alerts.collector_id LIMIT 1);

      UPDATE soc_incidents
      SET organization_id = COALESCE((SELECT u.organization_id FROM users u WHERE u.email = soc_incidents.created_by LIMIT 1), 'org-legacy-unassigned'),
          department_id = (SELECT u.department_id FROM users u WHERE u.email = soc_incidents.created_by LIMIT 1);

      UPDATE soc_response_actions
      SET organization_id = COALESCE(
            (SELECT i.organization_id FROM soc_incidents i WHERE i.id = soc_response_actions.incident_id LIMIT 1),
            (SELECT a.organization_id FROM soc_alerts a WHERE a.id = soc_response_actions.alert_id LIMIT 1),
            (SELECT u.organization_id FROM users u WHERE u.email = soc_response_actions.requested_by LIMIT 1),
            'org-legacy-unassigned'
          ),
          department_id = COALESCE(
            (SELECT i.department_id FROM soc_incidents i WHERE i.id = soc_response_actions.incident_id LIMIT 1),
            (SELECT u.department_id FROM users u WHERE u.email = soc_response_actions.requested_by LIMIT 1)
          );

      UPDATE soc_hunting_queries
      SET organization_id = COALESCE((SELECT u.organization_id FROM users u WHERE u.email = soc_hunting_queries.created_by LIMIT 1), 'org-legacy-unassigned'),
          department_id = (SELECT u.department_id FROM users u WHERE u.email = soc_hunting_queries.created_by LIMIT 1);

      UPDATE soc_forensic_artifacts
      SET organization_id = COALESCE((SELECT i.organization_id FROM soc_incidents i WHERE i.id = soc_forensic_artifacts.incident_id LIMIT 1), (SELECT u.organization_id FROM users u WHERE u.email = soc_forensic_artifacts.collected_by LIMIT 1), 'org-legacy-unassigned'),
          department_id = COALESCE((SELECT i.department_id FROM soc_incidents i WHERE i.id = soc_forensic_artifacts.incident_id LIMIT 1), (SELECT u.department_id FROM users u WHERE u.email = soc_forensic_artifacts.collected_by LIMIT 1));

      UPDATE soc_ai_investigations
      SET organization_id = COALESCE((SELECT u.organization_id FROM users u WHERE u.email = soc_ai_investigations.created_by LIMIT 1), 'org-legacy-unassigned'),
          department_id = (SELECT u.department_id FROM users u WHERE u.email = soc_ai_investigations.created_by LIMIT 1);

      CREATE INDEX IF NOT EXISTS idx_assets_org ON assets(organization_id, department_id);
      CREATE INDEX IF NOT EXISTS idx_scans_org ON scan_jobs(organization_id, department_id, status);
      CREATE INDEX IF NOT EXISTS idx_findings_org ON findings(organization_id, department_id, severity);
      CREATE INDEX IF NOT EXISTS idx_evidence_org ON evidence(organization_id, department_id);
      CREATE INDEX IF NOT EXISTS idx_http_history_org ON http_history(organization_id, created_at);
      CREATE INDEX IF NOT EXISTS idx_soc_events_org ON soc_events(organization_id, department_id, timestamp);
      CREATE INDEX IF NOT EXISTS idx_soc_alerts_org ON soc_alerts(organization_id, department_id, status);
      CREATE INDEX IF NOT EXISTS idx_soc_incidents_org ON soc_incidents(organization_id, department_id, status);
      CREATE INDEX IF NOT EXISTS idx_audit_logs_org ON audit_logs(organization_id, created_at);
      CREATE INDEX IF NOT EXISTS idx_notifications_org ON notifications(organization_id, read, created_at);
    `,
  },
  {
    version: 11,
    name: '011_soc_iocs_tenant_unique',
    sql: `
      CREATE TABLE soc_iocs_v11 (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL DEFAULT 'org-default-enterprise',
        department_id TEXT,
        indicator_type TEXT NOT NULL CHECK(indicator_type IN ('ip', 'domain', 'url', 'sha256', 'md5', 'sha1', 'malware_family')),
        value TEXT NOT NULL COLLATE NOCASE,
        threat_family TEXT NOT NULL,
        severity TEXT NOT NULL CHECK(severity IN ('critical', 'high', 'medium', 'low', 'info')),
        confidence_score INTEGER NOT NULL DEFAULT 75,
        status TEXT NOT NULL CHECK(status IN ('active', 'expired', 'false_positive')) DEFAULT 'active',
        source TEXT NOT NULL,
        tags_json TEXT NOT NULL DEFAULT '[]',
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        hit_count INTEGER NOT NULL DEFAULT 0,
        notes TEXT NOT NULL DEFAULT '',
        UNIQUE(organization_id, indicator_type, value)
      );

      INSERT INTO soc_iocs_v11 (
        id, organization_id, department_id, indicator_type, value, threat_family, severity, confidence_score,
        status, source, tags_json, first_seen, last_seen, hit_count, notes
      )
      SELECT
        id, organization_id, department_id, indicator_type, value, threat_family, severity, confidence_score,
        status, source, tags_json, first_seen, last_seen, hit_count, notes
      FROM soc_iocs;

      DROP TABLE soc_iocs;
      ALTER TABLE soc_iocs_v11 RENAME TO soc_iocs;

      CREATE INDEX IF NOT EXISTS idx_soc_iocs_val ON soc_iocs(value);
      CREATE INDEX IF NOT EXISTS idx_soc_iocs_org ON soc_iocs(organization_id, indicator_type, value);
    `,
  },
  {
    version: 12,
    name: '012_human_investigation_legal_accountability_sync',
    sql: `
      CREATE TABLE IF NOT EXISTS investigation_authorizations (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        department_id TEXT,
        case_id TEXT NOT NULL,
        purpose TEXT NOT NULL,
        legal_basis TEXT NOT NULL,
        authorization_reference TEXT NOT NULL,
        authorized_organization TEXT NOT NULL,
        responsible_department TEXT NOT NULL DEFAULT '',
        assigned_investigator TEXT NOT NULL,
        approving_authority TEXT NOT NULL DEFAULT '',
        scope TEXT NOT NULL,
        authorized_data_sources_json TEXT NOT NULL DEFAULT '[]',
        permitted_activities_json TEXT NOT NULL DEFAULT '[]',
        start_date TEXT NOT NULL,
        expiry_date TEXT NOT NULL,
        approval_status TEXT NOT NULL CHECK(approval_status IN ('pending', 'approved', 'rejected', 'expired', 'revoked', 'suspended')) DEFAULT 'pending',
        restrictions TEXT NOT NULL DEFAULT '',
        supporting_document_ref TEXT NOT NULL DEFAULT '',
        decided_by TEXT,
        decided_at TEXT,
        decision_reason TEXT NOT NULL DEFAULT '',
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (case_id) REFERENCES investigation_cases(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS investigation_evidence (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        department_id TEXT,
        case_id TEXT NOT NULL,
        parent_evidence_id TEXT,
        source TEXT NOT NULL,
        collector TEXT NOT NULL,
        collected_at TEXT NOT NULL,
        original_filename TEXT NOT NULL,
        mime_type TEXT NOT NULL DEFAULT 'text/plain',
        file_size INTEGER NOT NULL DEFAULT 0,
        sha256_hash TEXT NOT NULL,
        storage_location TEXT NOT NULL DEFAULT 'sqlite:investigation_evidence',
        content_text TEXT NOT NULL,
        metadata_json TEXT NOT NULL DEFAULT '{}',
        verification_status TEXT NOT NULL CHECK(verification_status IN ('unverified', 'verified', 'mismatch', 'rejected')) DEFAULT 'unverified',
        integrity_last_checked_at TEXT,
        integrity_status TEXT NOT NULL CHECK(integrity_status IN ('valid', 'mismatch')) DEFAULT 'valid',
        created_at TEXT NOT NULL,
        FOREIGN KEY (case_id) REFERENCES investigation_cases(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS investigation_timelines (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        department_id TEXT,
        case_id TEXT NOT NULL,
        event_timestamp TEXT NOT NULL,
        event_type TEXT NOT NULL CHECK(event_type IN ('observation', 'evidence_collected', 'telecom_event', 'geo_point', 'analysis', 'decision', 'authorization')),
        title TEXT NOT NULL,
        description TEXT NOT NULL,
        source_ref TEXT NOT NULL DEFAULT '',
        evidence_id TEXT,
        latitude REAL,
        longitude REAL,
        confidence_tier TEXT NOT NULL CHECK(confidence_tier IN ('sourced_fact', 'inferred_relationship', 'analyst_assessment', 'ai_hypothesis')) DEFAULT 'analyst_assessment',
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (case_id) REFERENCES investigation_cases(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS investigation_notes (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        department_id TEXT,
        case_id TEXT NOT NULL,
        note_type TEXT NOT NULL CHECK(note_type IN ('investigation_note', 'analyst_assessment', 'supervisor_review', 'hypothesis')) DEFAULT 'investigation_note',
        title TEXT NOT NULL,
        content TEXT NOT NULL,
        confidence_tier TEXT NOT NULL CHECK(confidence_tier IN ('sourced_fact', 'inferred_relationship', 'analyst_assessment', 'ai_hypothesis')) DEFAULT 'analyst_assessment',
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (case_id) REFERENCES investigation_cases(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS investigation_findings (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        department_id TEXT,
        case_id TEXT NOT NULL,
        title TEXT NOT NULL,
        severity TEXT NOT NULL CHECK(severity IN ('critical', 'high', 'medium', 'low', 'info')) DEFAULT 'medium',
        category TEXT NOT NULL DEFAULT 'general_investigation',
        confidence_tier TEXT NOT NULL CHECK(confidence_tier IN ('confirmed_fact', 'unverified_info', 'analyst_assessment', 'ai_hypothesis')) DEFAULT 'analyst_assessment',
        verification_status TEXT NOT NULL CHECK(verification_status IN ('pending', 'verified', 'rejected')) DEFAULT 'pending',
        verified_by TEXT,
        verified_at TEXT,
        evidence_ids_json TEXT NOT NULL DEFAULT '[]',
        summary TEXT NOT NULL,
        remediation_or_action TEXT NOT NULL DEFAULT '',
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (case_id) REFERENCES investigation_cases(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS investigation_reports (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        department_id TEXT,
        case_id TEXT NOT NULL,
        title TEXT NOT NULL,
        mode TEXT NOT NULL CHECK(mode IN ('human_manual', 'ai_assisted', 'combined')) DEFAULT 'human_manual',
        methodology TEXT NOT NULL,
        data_sources_json TEXT NOT NULL DEFAULT '[]',
        evidence_ids_json TEXT NOT NULL DEFAULT '[]',
        approval_refs_json TEXT NOT NULL DEFAULT '[]',
        limitations_json TEXT NOT NULL DEFAULT '[]',
        report_markdown TEXT NOT NULL,
        integrity_sha256 TEXT NOT NULL,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (case_id) REFERENCES investigation_cases(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS password_reset_tokens (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        email TEXT NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        expires_at TEXT NOT NULL,
        consumed_at TEXT,
        requested_ip TEXT NOT NULL DEFAULT '127.0.0.1',
        created_at TEXT NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS sync_events (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        department_id TEXT,
        bundle_id TEXT NOT NULL,
        case_id TEXT,
        device_id TEXT NOT NULL,
        user_email TEXT NOT NULL,
        original_timestamp TEXT NOT NULL,
        local_timestamp TEXT NOT NULL,
        server_receipt_timestamp TEXT NOT NULL,
        event_id TEXT NOT NULL,
        record_type TEXT NOT NULL,
        record_hash TEXT NOT NULL,
        provenance TEXT NOT NULL,
        sync_status TEXT NOT NULL CHECK(sync_status IN ('accepted', 'conflict', 'rejected_revoked', 'duplicate')) DEFAULT 'accepted',
        conflict_reason TEXT NOT NULL DEFAULT '',
        payload_json TEXT NOT NULL DEFAULT '{}',
        UNIQUE(organization_id, event_id)
      );

      -- Widen evidence_access_logs action CHECK constraint cleanly without losing records
      CREATE TABLE IF NOT EXISTS evidence_access_logs_v12 (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        department_id TEXT,
        case_id TEXT,
        evidence_id TEXT NOT NULL,
        evidence_kind TEXT NOT NULL,
        actor_email TEXT NOT NULL,
        action TEXT NOT NULL CHECK(action IN ('COLLECT', 'VIEW', 'DOWNLOAD', 'TRANSFER', 'ANALYZE', 'VERIFY', 'EXPORT', 'SHARE', 'HASH_MISMATCH')),
        reason TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL
      );

      INSERT INTO evidence_access_logs_v12 (
        id, organization_id, department_id, case_id, evidence_id, evidence_kind, actor_email, action, reason, created_at
      )
      SELECT
        id, organization_id, department_id, case_id, evidence_id, evidence_kind, actor_email, action, reason, created_at
      FROM evidence_access_logs;

      DROP TABLE evidence_access_logs;
      ALTER TABLE evidence_access_logs_v12 RENAME TO evidence_access_logs;

      CREATE INDEX IF NOT EXISTS idx_evidence_access_case ON evidence_access_logs(case_id, created_at);
      CREATE INDEX IF NOT EXISTS idx_inv_auth_case ON investigation_authorizations(case_id, approval_status);
      CREATE INDEX IF NOT EXISTS idx_inv_evid_case ON investigation_evidence(case_id, created_at);
      CREATE INDEX IF NOT EXISTS idx_inv_timeline_case ON investigation_timelines(case_id, event_timestamp);
      CREATE INDEX IF NOT EXISTS idx_inv_notes_case ON investigation_notes(case_id, created_at);
      CREATE INDEX IF NOT EXISTS idx_inv_findings_case ON investigation_findings(case_id, verification_status);
      CREATE INDEX IF NOT EXISTS idx_inv_reports_case ON investigation_reports(case_id, created_at);
      CREATE INDEX IF NOT EXISTS idx_pw_reset_user ON password_reset_tokens(user_id, consumed_at);
      CREATE INDEX IF NOT EXISTS idx_sync_events_org ON sync_events(organization_id, bundle_id);
    `,
  },
  {
    version: 13,
    name: '013_software_security_engineering',
    sql: `
      CREATE TABLE IF NOT EXISTS sse_projects (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        department_id TEXT,
        name TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        source_type TEXT NOT NULL CHECK(source_type IN ('zip', 'files', 'git', 'directory')) DEFAULT 'files',
        repo_url TEXT,
        default_branch TEXT,
        owner_confirmed_auth INTEGER NOT NULL DEFAULT 1,
        scope_config_json TEXT NOT NULL DEFAULT '{}',
        operating_mode TEXT NOT NULL CHECK(operating_mode IN ('autonomous_ai', 'hybrid_ai_native', 'human_supervised_ai', 'human_manual')) DEFAULT 'hybrid_ai_native',
        active_version_id TEXT,
        original_version_id TEXT,
        status TEXT NOT NULL CHECK(status IN ('active', 'archived')) DEFAULT 'active',
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS sse_project_versions (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        project_id TEXT NOT NULL,
        parent_version_id TEXT,
        version_number INTEGER NOT NULL,
        label TEXT NOT NULL,
        version_kind TEXT NOT NULL CHECK(version_kind IN ('immutable_original', 'working_copy', 'patch_applied', 'verified_snapshot', 'rollback_snapshot')) DEFAULT 'working_copy',
        sha256_tree_hash TEXT NOT NULL,
        files_json TEXT NOT NULL DEFAULT '[]',
        file_count INTEGER NOT NULL DEFAULT 0,
        total_bytes INTEGER NOT NULL DEFAULT 0,
        change_author TEXT NOT NULL,
        change_reason TEXT NOT NULL DEFAULT '',
        finding_id TEXT,
        approval_status TEXT NOT NULL CHECK(approval_status IN ('none', 'pending', 'approved', 'rejected')) DEFAULT 'none',
        verification_status TEXT NOT NULL CHECK(verification_status IN ('NOT_TESTED', 'PASS', 'FAIL', 'PARTIAL', 'BLOCKED', 'UNVERIFIED', 'NOT_APPLICABLE')) DEFAULT 'NOT_TESTED',
        created_at TEXT NOT NULL,
        FOREIGN KEY (project_id) REFERENCES sse_projects(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS sse_project_technologies (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        project_id TEXT NOT NULL,
        version_id TEXT NOT NULL,
        name TEXT NOT NULL,
        category TEXT NOT NULL,
        confidence TEXT NOT NULL CHECK(confidence IN ('confirmed', 'strongly_suspected', 'potential_weakness', 'informational')) DEFAULT 'confirmed',
        evidence_files_json TEXT NOT NULL DEFAULT '[]',
        detected_at TEXT NOT NULL,
        FOREIGN KEY (project_id) REFERENCES sse_projects(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS sse_assessment_jobs (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        department_id TEXT,
        project_id TEXT NOT NULL,
        version_id TEXT NOT NULL,
        operating_mode TEXT NOT NULL CHECK(operating_mode IN ('autonomous_ai', 'hybrid_ai_native', 'human_supervised_ai', 'human_manual')) DEFAULT 'hybrid_ai_native',
        status TEXT NOT NULL CHECK(status IN ('queued', 'running', 'completed', 'partially_completed', 'failed', 'cancelled', 'blocked')) DEFAULT 'queued',
        requested_analyzers_json TEXT NOT NULL DEFAULT '[]',
        coverage_json TEXT NOT NULL DEFAULT '{}',
        limitations_json TEXT NOT NULL DEFAULT '[]',
        ai_status TEXT NOT NULL CHECK(ai_status IN ('available', 'unavailable', 'disabled', 'blocked')) DEFAULT 'unavailable',
        ai_provider_used TEXT,
        started_by TEXT NOT NULL,
        started_at TEXT NOT NULL,
        completed_at TEXT,
        cancel_requested INTEGER NOT NULL DEFAULT 0,
        FOREIGN KEY (project_id) REFERENCES sse_projects(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS sse_agent_executions (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        job_id TEXT NOT NULL,
        project_id TEXT NOT NULL,
        agent_id TEXT NOT NULL,
        agent_name TEXT NOT NULL,
        responsibility TEXT NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('completed', 'failed', 'unavailable', 'blocked', 'skipped')) DEFAULT 'completed',
        input_summary_json TEXT NOT NULL DEFAULT '{}',
        output_json TEXT NOT NULL DEFAULT '{}',
        findings_count INTEGER NOT NULL DEFAULT 0,
        error_message TEXT,
        started_at TEXT NOT NULL,
        completed_at TEXT NOT NULL,
        FOREIGN KEY (job_id) REFERENCES sse_assessment_jobs(id) ON DELETE CASCADE,
        FOREIGN KEY (project_id) REFERENCES sse_projects(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS sse_findings (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        department_id TEXT,
        project_id TEXT NOT NULL,
        version_id TEXT NOT NULL,
        job_id TEXT NOT NULL,
        source_type TEXT NOT NULL CHECK(source_type IN ('native_engine', 'ai_agent', 'correlated')) DEFAULT 'native_engine',
        source_id TEXT NOT NULL,
        title TEXT NOT NULL,
        category TEXT NOT NULL,
        domain TEXT NOT NULL CHECK(domain IN ('frontend', 'backend', 'api', 'database', 'auth', 'supply_chain', 'infrastructure', 'mobile', 'bug', 'performance', 'quality', 'architecture')) DEFAULT 'backend',
        severity TEXT NOT NULL CHECK(severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL')) DEFAULT 'MEDIUM',
        confidence TEXT NOT NULL CHECK(confidence IN ('confirmed', 'strongly_suspected', 'potential_weakness', 'informational', 'unverified_hypothesis')) DEFAULT 'strongly_suspected',
        file_path TEXT NOT NULL,
        line_number INTEGER NOT NULL DEFAULT 1,
        evidence TEXT NOT NULL DEFAULT '',
        root_cause TEXT NOT NULL DEFAULT '',
        technical_explanation TEXT NOT NULL DEFAULT '',
        potential_impact TEXT NOT NULL DEFAULT '',
        recommended_remediation TEXT NOT NULL DEFAULT '',
        cwe_id TEXT,
        owasp_category TEXT,
        cvss_score REAL,
        correlated_ids_json TEXT NOT NULL DEFAULT '[]',
        lifecycle_status TEXT NOT NULL CHECK(lifecycle_status IN ('DETECTED', 'TRIAGED', 'REMEDIATION_PROPOSED', 'APPROVED', 'PATCH_APPLIED', 'TESTING', 'VERIFIED', 'FAILED', 'PARTIAL', 'UNVERIFIED', 'FALSE_POSITIVE')) DEFAULT 'DETECTED',
        owner_email TEXT,
        verification_evidence TEXT NOT NULL DEFAULT '',
        history_json TEXT NOT NULL DEFAULT '[]',
        fingerprint TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (project_id) REFERENCES sse_projects(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS sse_remediations (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        project_id TEXT NOT NULL,
        version_id TEXT NOT NULL,
        finding_id TEXT NOT NULL,
        proposal_type TEXT NOT NULL CHECK(proposal_type IN ('ai_assisted', 'rule_based', 'manual')) DEFAULT 'rule_based',
        target_file TEXT NOT NULL,
        explanation TEXT NOT NULL,
        root_cause TEXT NOT NULL,
        original_snippet TEXT NOT NULL,
        proposed_snippet TEXT NOT NULL,
        unified_diff TEXT NOT NULL,
        regression_risk TEXT NOT NULL DEFAULT 'low',
        requires_human_approval INTEGER NOT NULL DEFAULT 1,
        approval_status TEXT NOT NULL CHECK(approval_status IN ('pending', 'approved', 'rejected', 'applied', 'rolled_back')) DEFAULT 'pending',
        approved_by TEXT,
        approved_at TEXT,
        applied_version_id TEXT,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (project_id) REFERENCES sse_projects(id) ON DELETE CASCADE,
        FOREIGN KEY (finding_id) REFERENCES sse_findings(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS sse_test_runs (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        project_id TEXT NOT NULL,
        version_id TEXT NOT NULL,
        remediation_id TEXT,
        test_types_json TEXT NOT NULL DEFAULT '[]',
        overall_status TEXT NOT NULL CHECK(overall_status IN ('PASS', 'FAIL', 'PARTIAL', 'BLOCKED', 'NOT_TESTED', 'NOT_APPLICABLE')) DEFAULT 'NOT_TESTED',
        checks_json TEXT NOT NULL DEFAULT '[]',
        output_log TEXT NOT NULL DEFAULT '',
        isolated_workdir_note TEXT NOT NULL DEFAULT '',
        executed_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        completed_at TEXT NOT NULL,
        FOREIGN KEY (project_id) REFERENCES sse_projects(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS sse_reports (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        project_id TEXT NOT NULL,
        version_id TEXT NOT NULL,
        report_type TEXT NOT NULL CHECK(report_type IN ('technical', 'executive')) DEFAULT 'technical',
        title TEXT NOT NULL,
        markdown_content TEXT NOT NULL,
        json_payload TEXT NOT NULL DEFAULT '{}',
        coverage_pct REAL NOT NULL DEFAULT 0,
        integrity_sha256 TEXT NOT NULL,
        generated_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (project_id) REFERENCES sse_projects(id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_sse_projects_org ON sse_projects(organization_id, department_id, created_at);
      CREATE INDEX IF NOT EXISTS idx_sse_versions_proj ON sse_project_versions(project_id, version_number);
      CREATE INDEX IF NOT EXISTS idx_sse_tech_proj ON sse_project_technologies(project_id, version_id);
      CREATE INDEX IF NOT EXISTS idx_sse_jobs_proj ON sse_assessment_jobs(project_id, started_at);
      CREATE INDEX IF NOT EXISTS idx_sse_agents_job ON sse_agent_executions(job_id);
      CREATE INDEX IF NOT EXISTS idx_sse_findings_proj ON sse_findings(project_id, version_id, severity, lifecycle_status);
      CREATE INDEX IF NOT EXISTS idx_sse_remed_proj ON sse_remediations(project_id, finding_id, approval_status);
      CREATE INDEX IF NOT EXISTS idx_sse_tests_proj ON sse_test_runs(project_id, version_id);
      CREATE INDEX IF NOT EXISTS idx_sse_reports_proj ON sse_reports(project_id, created_at);
    `,
  },
  {
    version: 14,
    name: '014_cyber_protection_infrastructure',
    sql: `
      CREATE TABLE IF NOT EXISTS cp_protected_assets (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        department_id TEXT,
        domain_scope TEXT NOT NULL CHECK(domain_scope IN ('personal', 'enterprise', 'infrastructure')),
        asset_category TEXT NOT NULL CHECK(asset_category IN (
          'personal_identity', 'personal_email', 'personal_device', 'personal_browser_dns',
          'home_network', 'website', 'api', 'org_email', 'endpoint_workstation',
          'network_perimeter', 'database', 'data_dlp', 'org_identity',
          'physical_server', 'virtual_machine', 'cloud_infra', 'container_k8s',
          'backup_recovery', 'operating_system'
        )),
        os_family TEXT CHECK(os_family IN ('windows_server', 'windows_desktop', 'linux', 'macos', 'android', 'ios', 'container_os', 'appliance', 'none')) DEFAULT 'none',
        name TEXT NOT NULL,
        target_value TEXT NOT NULL,
        environment TEXT NOT NULL CHECK(environment IN ('production', 'staging', 'development', 'personal', 'local_fixture')) DEFAULT 'production',
        deployment_mode TEXT NOT NULL CHECK(deployment_mode IN ('local', 'cloud', 'hybrid')) DEFAULT 'hybrid',
        operating_mode TEXT NOT NULL CHECK(operating_mode IN ('autonomous_policy', 'ai_assisted', 'human_supervised', 'human_manual')) DEFAULT 'ai_assisted',
        owner_confirmed_auth INTEGER NOT NULL DEFAULT 0,
        protection_status TEXT NOT NULL CHECK(protection_status IN (
          'CONNECTED', 'MONITORED', 'PROTECTED', 'PARTIALLY PROTECTED',
          'AT RISK', 'OFFLINE', 'UNAVAILABLE', 'NOT CONFIGURED', 'NOT TESTED', 'FAILED'
        )) DEFAULT 'NOT TESTED',
        agent_id TEXT,
        connector_id TEXT,
        monitor_interval_sec INTEGER NOT NULL DEFAULT 300,
        baseline_sha256 TEXT,
        baseline_json TEXT NOT NULL DEFAULT '{}',
        dependencies_json TEXT NOT NULL DEFAULT '[]',
        limitations_json TEXT NOT NULL DEFAULT '[]',
        last_checked_at TEXT,
        last_heartbeat_at TEXT,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS cp_protection_agents (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        department_id TEXT,
        asset_id TEXT NOT NULL,
        hostname TEXT NOT NULL,
        os_family TEXT NOT NULL CHECK(os_family IN ('windows_server', 'windows_desktop', 'linux', 'macos', 'android', 'ios', 'container_os', 'appliance')),
        os_version TEXT NOT NULL DEFAULT '',
        agent_version TEXT NOT NULL DEFAULT '1.0.0',
        token_hash TEXT NOT NULL UNIQUE,
        capabilities_json TEXT NOT NULL DEFAULT '[]',
        telemetry_summary_json TEXT NOT NULL DEFAULT '{}',
        heartbeat_interval_sec INTEGER NOT NULL DEFAULT 60,
        status TEXT NOT NULL CHECK(status IN ('CONNECTED', 'OFFLINE', 'PENDING_ENROLLMENT', 'REVOKED')) DEFAULT 'PENDING_ENROLLMENT',
        last_heartbeat_at TEXT,
        last_ip TEXT,
        enrolled_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (asset_id) REFERENCES cp_protected_assets(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS cp_connectors (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        department_id TEXT,
        connector_type TEXT NOT NULL CHECK(connector_type IN (
          'firewall', 'ids_ips', 'waf', 'edr_agent', 'email_gateway',
          'identity_provider', 'cloud_aws', 'cloud_azure', 'cloud_gcp',
          'kubernetes', 'database_audit', 'dlp', 'backup_vault',
          'mobile_mdm', 'ddos_mitigation'
        )),
        name TEXT NOT NULL,
        endpoint_url TEXT,
        auth_scheme TEXT NOT NULL DEFAULT 'bearer_token',
        encrypted_secret_json TEXT,
        has_credentials INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL CHECK(status IN ('CONNECTED', 'NOT CONFIGURED', 'OFFLINE', 'UNAVAILABLE', 'ERROR')) DEFAULT 'NOT CONFIGURED',
        capabilities_json TEXT NOT NULL DEFAULT '[]',
        last_checked_at TEXT,
        last_error TEXT,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS cp_protection_policies (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        department_id TEXT,
        name TEXT NOT NULL,
        domain_scope TEXT NOT NULL CHECK(domain_scope IN ('personal', 'enterprise', 'infrastructure', 'universal')),
        operating_mode TEXT NOT NULL CHECK(operating_mode IN ('autonomous_policy', 'ai_assisted', 'human_supervised', 'human_manual')) DEFAULT 'ai_assisted',
        auto_respond_low_risk INTEGER NOT NULL DEFAULT 1,
        require_human_approval_high_risk INTEGER NOT NULL DEFAULT 1,
        allowed_actions_json TEXT NOT NULL DEFAULT '[]',
        monitoring_interval_sec INTEGER NOT NULL DEFAULT 300,
        heartbeat_timeout_sec INTEGER NOT NULL DEFAULT 180,
        enabled INTEGER NOT NULL DEFAULT 1,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS cp_engine_health (
        engine_id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        domain_scope TEXT NOT NULL DEFAULT 'universal',
        category TEXT NOT NULL,
        version TEXT NOT NULL DEFAULT '1.0.0',
        health_status TEXT NOT NULL CHECK(health_status IN ('OPERATIONAL', 'DEGRADED', 'NOT CONFIGURED', 'OFFLINE', 'UNAVAILABLE', 'ERROR')) DEFAULT 'OPERATIONAL',
        execution_status TEXT NOT NULL CHECK(execution_status IN ('IDLE', 'RUNNING', 'COMPLETED', 'FAILED', 'NOT TESTED')) DEFAULT 'IDLE',
        capabilities_json TEXT NOT NULL DEFAULT '[]',
        limitations TEXT NOT NULL DEFAULT '',
        executions_count INTEGER NOT NULL DEFAULT 0,
        last_executed_at TEXT,
        last_error TEXT,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS cp_monitoring_jobs (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        department_id TEXT,
        asset_id TEXT,
        job_type TEXT NOT NULL CHECK(job_type IN (
          'continuous_web_check', 'continuous_api_check', 'continuous_dns_email',
          'agent_heartbeat_watch', 'telemetry_evaluation', 'connector_health_probe',
          'recovery_verification', 'asset_discovery', 'backup_integrity_check'
        )),
        schedule_interval_sec INTEGER NOT NULL DEFAULT 300,
        status TEXT NOT NULL CHECK(status IN ('scheduled', 'running', 'completed', 'failed', 'cancelled', 'paused')) DEFAULT 'scheduled',
        last_run_at TEXT,
        next_run_at TEXT,
        run_count INTEGER NOT NULL DEFAULT 0,
        last_summary TEXT NOT NULL DEFAULT '',
        last_error TEXT,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS cp_telemetry_events (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        department_id TEXT,
        asset_id TEXT,
        agent_id TEXT,
        engine_id TEXT,
        source_type TEXT NOT NULL,
        event_category TEXT NOT NULL,
        severity TEXT NOT NULL CHECK(severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')),
        summary TEXT NOT NULL,
        raw_payload_json TEXT NOT NULL DEFAULT '{}',
        normalized_json TEXT NOT NULL DEFAULT '{}',
        evidence_sha256 TEXT NOT NULL,
        soc_event_id TEXT,
        is_synthetic_fixture INTEGER NOT NULL DEFAULT 0,
        observed_at TEXT NOT NULL,
        ingested_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS cp_alerts (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        department_id TEXT,
        asset_id TEXT,
        engine_id TEXT NOT NULL,
        event_id TEXT,
        soc_alert_id TEXT,
        title TEXT NOT NULL,
        description TEXT NOT NULL,
        severity TEXT NOT NULL CHECK(severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')),
        classification TEXT NOT NULL CHECK(classification IN (
          'confirmed_malicious', 'suspicious', 'anomaly', 'misconfiguration', 'unverified_hypothesis',
          'false_positive_candidate', 'insufficient_evidence', 'unavailable_telemetry'
        )),
        status TEXT NOT NULL CHECK(status IN ('open', 'triaged', 'investigating', 'contained', 'resolved', 'false_positive')) DEFAULT 'open',
        mitre_tactic TEXT,
        mitre_technique TEXT,
        evidence_json TEXT NOT NULL DEFAULT '{}',
        recommended_action TEXT NOT NULL DEFAULT '',
        incident_id TEXT,
        assigned_to TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS cp_incidents (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        department_id TEXT,
        asset_id TEXT,
        soc_incident_id TEXT,
        title TEXT NOT NULL,
        summary TEXT NOT NULL,
        severity TEXT NOT NULL CHECK(severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')),
        lifecycle_stage TEXT NOT NULL CHECK(lifecycle_stage IN (
          'DETECTED', 'TELEMETRY_VERIFIED', 'TRIAGED', 'AI_EXPLAINED', 'HUMAN_APPROVED',
          'CONTAINED', 'ERADICATED', 'RECOVERING', 'VERIFIED_RESTORED', 'POST_INCIDENT_REVIEW',
          'CLOSED', 'FAILED', 'FALSE_POSITIVE'
        )) DEFAULT 'DETECTED',
        alert_ids_json TEXT NOT NULL DEFAULT '[]',
        timeline_json TEXT NOT NULL DEFAULT '[]',
        containment_summary TEXT NOT NULL DEFAULT '',
        root_cause_summary TEXT NOT NULL DEFAULT '',
        assigned_to TEXT,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        closed_at TEXT
      );

      CREATE TABLE IF NOT EXISTS cp_response_actions (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        department_id TEXT,
        asset_id TEXT,
        incident_id TEXT,
        alert_id TEXT,
        soc_response_id TEXT,
        action_type TEXT NOT NULL CHECK(action_type IN (
          'block_ip', 'rate_limit_endpoint', 'quarantine_process_notice', 'isolate_host',
          'revoke_user_session', 'quarantine_email_rule', 'dns_sinkhole_blocklist',
          'waf_virtual_patch', 'backup_snapshot_lock', 'notify_owner'
        )),
        risk_level TEXT NOT NULL CHECK(risk_level IN ('low', 'medium', 'high', 'critical')),
        execution_mode TEXT NOT NULL CHECK(execution_mode IN ('dry_run', 'controlled_local', 'external_connector')),
        target_entity TEXT NOT NULL,
        reason TEXT NOT NULL,
        requires_human_approval INTEGER NOT NULL DEFAULT 1,
        approval_status TEXT NOT NULL CHECK(approval_status IN ('auto_approved', 'pending_approval', 'approved', 'rejected')) DEFAULT 'pending_approval',
        execution_status TEXT NOT NULL CHECK(execution_status IN ('pending', 'executed', 'simulated', 'blocked_no_connector', 'rolled_back', 'failed')) DEFAULT 'pending',
        connector_id TEXT,
        rollback_plan TEXT NOT NULL,
        result_notes TEXT NOT NULL DEFAULT '',
        requested_by TEXT NOT NULL,
        approved_by TEXT,
        approved_at TEXT,
        executed_at TEXT,
        rolled_back_at TEXT,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS cp_recovery_plans (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        department_id TEXT,
        asset_id TEXT NOT NULL,
        incident_id TEXT,
        plan_name TEXT NOT NULL,
        backup_source TEXT NOT NULL,
        backup_sha256 TEXT,
        rpo_minutes INTEGER NOT NULL DEFAULT 60,
        rto_minutes INTEGER NOT NULL DEFAULT 240,
        verification_steps_json TEXT NOT NULL DEFAULT '[]',
        verification_evidence_json TEXT NOT NULL DEFAULT '{}',
        verification_status TEXT NOT NULL CHECK(verification_status IN ('NOT TESTED', 'IN_PROGRESS', 'VERIFIED_RESTORED', 'FAILED', 'PARTIAL')) DEFAULT 'NOT TESTED',
        last_verified_at TEXT,
        verified_by TEXT,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (asset_id) REFERENCES cp_protected_assets(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS cp_ai_investigations (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        department_id TEXT,
        agent_id TEXT NOT NULL,
        agent_name TEXT NOT NULL,
        target_type TEXT NOT NULL CHECK(target_type IN ('asset', 'alert', 'incident', 'telemetry_batch', 'phishing', 'recovery')),
        target_id TEXT NOT NULL,
        operating_mode TEXT NOT NULL,
        ai_status TEXT NOT NULL CHECK(ai_status IN ('completed', 'unavailable', 'disabled', 'failed')),
        provider_used TEXT,
        evidence_classification TEXT CHECK(evidence_classification IN (
          'confirmed_malicious', 'suspicious', 'anomaly', 'misconfiguration', 'unverified_hypothesis',
          'false_positive_candidate', 'insufficient_evidence', 'unavailable_telemetry'
        )) DEFAULT 'unverified_hypothesis',
        summary TEXT NOT NULL,
        findings_json TEXT NOT NULL DEFAULT '[]',
        recommended_actions_json TEXT NOT NULL DEFAULT '[]',
        limitations_json TEXT NOT NULL DEFAULT '[]',
        cited_record_ids_json TEXT NOT NULL DEFAULT '[]',
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS cp_reports (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        department_id TEXT,
        customer_mode TEXT NOT NULL CHECK(customer_mode IN ('personal', 'enterprise', 'government')),
        report_type TEXT NOT NULL CHECK(report_type IN ('protection_posture', 'incident_response', 'recovery_audit', 'executive_summary')),
        title TEXT NOT NULL,
        markdown_content TEXT NOT NULL,
        json_payload TEXT NOT NULL DEFAULT '{}',
        integrity_sha256 TEXT NOT NULL,
        generated_by TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_cp_assets_org ON cp_protected_assets(organization_id, department_id, domain_scope, protection_status);
      CREATE INDEX IF NOT EXISTS idx_cp_agents_org ON cp_protection_agents(organization_id, asset_id, status);
      CREATE INDEX IF NOT EXISTS idx_cp_connectors_org ON cp_connectors(organization_id, connector_type, status);
      CREATE INDEX IF NOT EXISTS idx_cp_jobs_next ON cp_monitoring_jobs(organization_id, status, next_run_at);
      CREATE INDEX IF NOT EXISTS idx_cp_telemetry_org ON cp_telemetry_events(organization_id, asset_id, ingested_at);
      CREATE INDEX IF NOT EXISTS idx_cp_alerts_org ON cp_alerts(organization_id, status, severity, created_at);
      CREATE INDEX IF NOT EXISTS idx_cp_incidents_org ON cp_incidents(organization_id, lifecycle_stage, updated_at);
      CREATE INDEX IF NOT EXISTS idx_cp_responses_org ON cp_response_actions(organization_id, approval_status, execution_status);
      CREATE INDEX IF NOT EXISTS idx_cp_recovery_org ON cp_recovery_plans(organization_id, asset_id, verification_status);
      CREATE INDEX IF NOT EXISTS idx_cp_ai_org ON cp_ai_investigations(organization_id, created_at);
    `,
  },
  {
    version: 15,
    name: '015_passive_iot_ot_inventory_assessment',
    sql: `
      CREATE TABLE IF NOT EXISTS iot_ot_assets (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        department_id TEXT,
        device_key TEXT NOT NULL,
        display_name TEXT NOT NULL,
        device_class TEXT NOT NULL CHECK(device_class IN ('iot', 'ot', 'network_appliance', 'building_system', 'medical_device', 'unknown')),
        ip_address TEXT,
        mac_address TEXT,
        manufacturer TEXT NOT NULL DEFAULT '',
        model TEXT NOT NULL DEFAULT '',
        firmware_version TEXT NOT NULL DEFAULT '',
        criticality TEXT NOT NULL CHECK(criticality IN ('low', 'medium', 'high', 'critical', 'unknown')) DEFAULT 'unknown',
        protocols_json TEXT NOT NULL DEFAULT '[]',
        source_type TEXT NOT NULL CHECK(source_type IN ('passive_sensor_export', 'readonly_management_export', 'cmdb_import', 'manual_inventory')),
        first_seen_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL,
        last_assessed_at TEXT NOT NULL,
        last_scan_id TEXT NOT NULL,
        created_by TEXT NOT NULL,
        updated_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE(organization_id, device_key)
      );

      CREATE TABLE IF NOT EXISTS iot_ot_observations (
        id TEXT PRIMARY KEY,
        asset_id TEXT NOT NULL,
        organization_id TEXT NOT NULL,
        department_id TEXT,
        scan_id TEXT NOT NULL,
        source_type TEXT NOT NULL CHECK(source_type IN ('passive_sensor_export', 'readonly_management_export', 'cmdb_import', 'manual_inventory')),
        observed_at TEXT NOT NULL,
        assessment_json TEXT NOT NULL,
        evidence_id TEXT NOT NULL,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY(asset_id) REFERENCES iot_ot_assets(id) ON DELETE CASCADE,
        FOREIGN KEY(scan_id) REFERENCES scan_jobs(id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_iot_ot_assets_org_seen ON iot_ot_assets(organization_id, department_id, last_seen_at);
      CREATE INDEX IF NOT EXISTS idx_iot_ot_observations_asset ON iot_ot_observations(asset_id, created_at);
      CREATE INDEX IF NOT EXISTS idx_iot_ot_observations_org ON iot_ot_observations(organization_id, department_id, created_at);

      UPDATE organizations
      SET enabled_modules_json = CASE
        WHEN trim(enabled_modules_json) = '[]' THEN '["iot_ot"]'
        WHEN NOT EXISTS (
          SELECT 1 FROM json_each(organizations.enabled_modules_json) WHERE value = 'iot_ot'
        ) THEN json_insert(organizations.enabled_modules_json, '$[#]', 'iot_ot')
        ELSE enabled_modules_json
      END
      WHERE json_valid(enabled_modules_json) AND json_type(enabled_modules_json) = 'array';
    `,
  },
  {
    version: 16,
    name: '016_encrypted_backup_catalog',
    sql: `
      CREATE TABLE IF NOT EXISTS backup_artifacts (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        department_id TEXT,
        sha256 TEXT NOT NULL,
        key_version INTEGER NOT NULL,
        artifact_size INTEGER NOT NULL,
        plaintext_size INTEGER NOT NULL,
        status TEXT NOT NULL CHECK(status IN (
          'EXPORTED',
          'VERIFIED',
          'VERIFICATION_FAILED',
          'EXPIRED',
          'DELETED'
        )),
        created_by TEXT NOT NULL,
        expires_at TEXT,
        source TEXT NOT NULL DEFAULT 'admin_api',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_backup_artifacts_org_created
        ON backup_artifacts(organization_id, created_at);
      CREATE INDEX IF NOT EXISTS idx_backup_artifacts_expiry
        ON backup_artifacts(expires_at, status);
    `,
  },
];






