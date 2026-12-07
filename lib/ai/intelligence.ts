import crypto from 'node:crypto';
import { GoogleGenAI } from '@google/genai';
import { getDb } from '@/lib/db';
import { validateResolvedAddressSafety, validateUrlSafety } from '@/lib/security/scope';
import type { AiAnalysisRecord, AiProviderRecord, FindingRecord } from '@/lib/types';

function getGeminiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
    throw new Error(
      'GEMINI_API_KEY is not configured in server environment. Configure it in Settings > Secrets to enable Gemini intelligence.'
    );
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

export async function testAiProviderConnection(providerId: string): Promise<{
  operational: boolean;
  message: string;
  provider: AiProviderRecord;
}> {
  const db = getDb();
  const provider = db.prepare('SELECT * FROM ai_providers WHERE id = ?').get(providerId) as
    | AiProviderRecord
    | undefined;
  if (!provider) throw new Error('AI provider not found');

  const now = new Date().toISOString();
  if (!provider.enabled) {
    db.prepare("UPDATE ai_providers SET status = 'DISABLED', last_tested_at = ? WHERE id = ?").run(
      now,
      providerId
    );
    const updated = db.prepare('SELECT * FROM ai_providers WHERE id = ?').get(providerId) as AiProviderRecord;
    return { operational: false, message: 'Provider is currently disabled.', provider: updated };
  }

  try {
    if (provider.provider_type === 'gemini') {
      const ai = getGeminiClient();
      const response = await ai.models.generateContent({
        model: provider.model_id || 'gemini-4-hydrogen',
        contents: 'Respond with exactly: AWM_AI_READY',
      });
      const text = (response.text || '').trim();
      db.prepare(
        "UPDATE ai_providers SET status = 'OPERATIONAL', last_tested_at = ?, last_error = NULL WHERE id = ?"
      ).run(now, providerId);
      const updated = db.prepare('SELECT * FROM ai_providers WHERE id = ?').get(providerId) as AiProviderRecord;
      return { operational: true, message: `Gemini connected (${text.slice(0, 40)})`, provider: updated };
    }

    if (provider.endpoint_url) {
      const urlCheck = validateUrlSafety(provider.endpoint_url);
      if (!urlCheck.valid) {
        throw new Error(urlCheck.error || 'Unsafe provider endpoint URL');
      }
      const dnsCheck = await validateResolvedAddressSafety(provider.endpoint_url, { allowLocalFixture: false });
      if (!dnsCheck.safe) {
        throw new Error(dnsCheck.error || 'Provider endpoint URL blocked by SSRF policy');
      }
      const res = await fetch(provider.endpoint_url, {
        method: 'GET',
        redirect: 'manual',
        signal: AbortSignal.timeout(4000),
      });
      db.prepare(
        "UPDATE ai_providers SET status = 'OPERATIONAL', last_tested_at = ?, last_error = NULL WHERE id = ?"
      ).run(now, providerId);
      const updated = db.prepare('SELECT * FROM ai_providers WHERE id = ?').get(providerId) as AiProviderRecord;
      return { operational: true, message: `Endpoint reachable (HTTP ${res.status})`, provider: updated };
    }

    throw new Error('Provider endpoint URL is not configured.');
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : 'Connection test failed';
    const nextStatus = errMsg.includes('not configured') ? 'NOT CONFIGURED' : 'FAILED';
    db.prepare('UPDATE ai_providers SET status = ?, last_tested_at = ?, last_error = ? WHERE id = ?').run(
      nextStatus,
      now,
      errMsg,
      providerId
    );
    const updated = db.prepare('SELECT * FROM ai_providers WHERE id = ?').get(providerId) as AiProviderRecord;
    return { operational: false, message: errMsg, provider: updated };
  }
}

export async function runAiSecurityAnalysis(params: {
  providerId?: string;
  analysisType: AiAnalysisRecord['analysis_type'];
  findingIds: string[];
  analystQuestion?: string;
  createdBy: string;
  organizationId: string;
  departmentId?: string | null;
}): Promise<AiAnalysisRecord> {
  const db = getDb();

  const provider = (
    params.providerId
      ? db
          .prepare("SELECT * FROM ai_providers WHERE id = ? AND (organization_id = ? OR organization_id = 'platform')")
          .get(params.providerId, params.organizationId)
      : db
          .prepare("SELECT * FROM ai_providers WHERE (organization_id = ? OR organization_id = 'platform') AND is_default = 1 LIMIT 1")
          .get(params.organizationId)
  ) as AiProviderRecord | undefined;

  if (!provider) throw new Error('No AI provider configured for your organization.');
  if (!provider.enabled) {
    throw new Error(
      'AI Intelligence subsystem is currently disabled. All System A native security tools operate independently.'
    );
  }

  // Strictly ground AI analysis ONLY on real System A database findings and evidence in caller's org
  let findings: Array<FindingRecord & { raw_excerpt?: string }> = [];
  if (params.findingIds.length > 0) {
    const placeholders = params.findingIds.map(() => '?').join(',');
    findings = db
      .prepare(
        `SELECT f.*, e.raw_excerpt
         FROM findings f
         LEFT JOIN evidence e ON e.id = f.evidence_id
         WHERE f.organization_id = ? AND f.id IN (${placeholders})`
      )
      .all(params.organizationId, ...params.findingIds) as Array<FindingRecord & { raw_excerpt?: string }>;
  } else {
    findings = db
      .prepare(
        `SELECT f.*, e.raw_excerpt
         FROM findings f
         LEFT JOIN evidence e ON e.id = f.evidence_id
         WHERE f.organization_id = ?
         ORDER BY f.created_at DESC LIMIT 15`
      )
      .all(params.organizationId) as Array<FindingRecord & { raw_excerpt?: string }>;
  }

  const recentTerminals = db
    .prepare(
      `SELECT command, args_json, status, exit_code, substr(stdout_log, 1, 400) as stdout_preview
       FROM terminal_executions
       WHERE organization_id = ?
       ORDER BY started_at DESC LIMIT 6`
    )
    .all(params.organizationId);

  const recentPaths = db
    .prepare(
      `SELECT title, confidence_tier, impact
       FROM attack_paths
       WHERE organization_id = ?
       ORDER BY created_at DESC LIMIT 6`
    )
    .all(params.organizationId);

  const discoveredAssetsCount = (
    db
      .prepare('SELECT COUNT(*) as cnt FROM discovered_assets WHERE organization_id = ?')
      .get(params.organizationId) as { cnt: number }
  ).cnt;

  if (findings.length === 0 && recentTerminals.length === 0 && !params.analystQuestion?.trim()) {
    throw new Error(
      'No genuine System A findings or runtime telemetry exist in your organization database to analyze. Run a native security scan or tool execution first.'
    );
  }

  const groundedContext = findings.map((f) => ({
    id: f.id,
    engine: f.engine_id,
    title: f.title,
    severity: f.severity,
    confidence: f.confidence,
    component: f.affected_component,
    detectionMethod: f.detection_method,
    evidenceExcerpt: (f.raw_excerpt || '').slice(0, 600),
  }));

  const systemInstruction = `You are System B (AWM AI Security Intelligence) assisting human cybersecurity analysts.
STRICT RULES:
1. Only analyze the genuine System A findings, evidence, attack paths, and tool execution outputs supplied in the JSON context below.
2. Never fabricate scan execution, evidence, CVE IDs, or confirmed vulnerabilities not present in the provided data.
3. Explicitly prefix analytical conclusions as hypotheses for human review. Never execute commands autonomously.
4. Provide actionable engineering remediation, validation next steps, and risk prioritization.`;

  const userPrompt = `Analysis Task: ${params.analysisType}
${params.analystQuestion ? `Analyst Question: ${params.analystQuestion}\n` : ''}
Discovered Engagement Assets Count: ${discoveredAssetsCount}
Genuine System A Findings (${groundedContext.length}):
${JSON.stringify(groundedContext, null, 2)}

Recent Attack Paths (${recentPaths.length}):
${JSON.stringify(recentPaths, null, 2)}

Recent Runtime Tool Executions (${recentTerminals.length}):
${JSON.stringify(recentTerminals, null, 2)}`;

  let responseText = '';
  let tokensUsed = 0;

  if (provider.provider_type === 'gemini') {
    const ai = getGeminiClient();
    const res = await ai.models.generateContent({
      model: provider.model_id || 'gemini-4-hydrogen',
      contents: userPrompt,
      config: { systemInstruction },
    });
    responseText = res.text || 'No response returned by Gemini.';
    tokensUsed = res.usageMetadata?.totalTokenCount ?? 0;
  } else {
    throw new Error(`Provider type "${provider.provider_type}" requires external endpoint key configuration.`);
  }

  const record: AiAnalysisRecord = {
    id: crypto.randomUUID(),
    provider_id: provider.id,
    model_id: provider.model_id,
    analysis_type: params.analysisType,
    target_ids_json: JSON.stringify(findings.map((f) => f.id)),
    prompt_summary: params.analystQuestion || `${params.analysisType} across ${findings.length} finding(s)`,
    response_markdown: responseText,
    is_hypothesis: 1,
    tokens_used: tokensUsed,
    created_by: params.createdBy,
    created_at: new Date().toISOString(),
  };

  try {
    db.prepare(
      'UPDATE ai_providers SET request_count = COALESCE(request_count, 0) + 1, tokens_used = COALESCE(tokens_used, 0) + ? WHERE id = ?'
    ).run(tokensUsed, provider.id);
  } catch {
    // ignore before migration v7
  }

  db.prepare(`
    INSERT INTO ai_analyses (
      id, organization_id, department_id, provider_id, model_id, analysis_type, target_ids_json, prompt_summary,
      response_markdown, is_hypothesis, tokens_used, created_by, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    record.id,
    params.organizationId,
    params.departmentId ?? null,
    record.provider_id,
    record.model_id,
    record.analysis_type,
    record.target_ids_json,
    record.prompt_summary,
    record.response_markdown,
    record.is_hypothesis,
    record.tokens_used,
    record.created_by,
    record.created_at
  );

  return record;
}

export async function tryOptionalAiReasoning(params: {
  systemInstruction: string;
  userPrompt: string;
  organizationId?: string | null;
}): Promise<{ usedProvider: string | null; text: string | null; tokensUsed: number; fallbackReason?: string }> {
  const db = getDb();
  const candidates = (
    params.organizationId
      ? db
          .prepare(
            `SELECT * FROM ai_providers
             WHERE enabled = 1 AND (organization_id = ? OR organization_id = 'platform')
             ORDER BY
               CASE COALESCE(role, 'primary') WHEN 'primary' THEN 1 WHEN 'secondary' THEN 2 ELSE 3 END,
               is_default DESC,
               created_at ASC`
          )
          .all(params.organizationId)
      : db
          .prepare(
            `SELECT * FROM ai_providers
             WHERE enabled = 1 AND organization_id = 'platform'
             ORDER BY
               CASE COALESCE(role, 'primary') WHEN 'primary' THEN 1 WHEN 'secondary' THEN 2 ELSE 3 END,
               is_default DESC,
               created_at ASC`
          )
          .all()
  ) as AiProviderRecord[];

  const geminiKeyOk = Boolean(process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY !== 'MY_GEMINI_API_KEY');

  for (const provider of candidates) {
    if (provider.provider_type === 'gemini' && geminiKeyOk) {
      try {
        const ai = getGeminiClient();
        const res = await ai.models.generateContent({
          model: provider.model_id || 'gemini-4-hydrogen',
          contents: params.userPrompt,
          config: { systemInstruction: params.systemInstruction },
        });
        const text = (res.text || '').trim();
        const tokens = res.usageMetadata?.totalTokenCount ?? 0;
        if (text) {
          db.prepare(
            "UPDATE ai_providers SET status = 'OPERATIONAL', request_count = COALESCE(request_count, 0) + 1, tokens_used = COALESCE(tokens_used, 0) + ?, last_error = NULL WHERE id = ?"
          ).run(tokens, provider.id);
          return { usedProvider: `${provider.name} (${provider.model_id})`, text, tokensUsed: tokens };
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Provider invocation error';
        db.prepare("UPDATE ai_providers SET status = 'FAILED', last_error = ? WHERE id = ?").run(msg, provider.id);
      }
    }
  }

  return {
    usedProvider: null,
    text: null,
    tokensUsed: 0,
    fallbackReason: 'External AI provider unavailable or disabled; executed deterministic offline AWM reasoning.',
  };
}

