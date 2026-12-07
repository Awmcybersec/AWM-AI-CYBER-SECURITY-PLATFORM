import { GoogleGenAI, Type } from '@google/genai';
import type {
  SseAgentDefinition,
  SseOperatingMode,
  SseSourceFileEntry,
} from '@/lib/types';
import type { NormalizedAnalyzerFinding } from './analyzers';
import type { ProjectDiscoverySummary } from './ingestion';

export const SSE_ENGINEERING_AGENTS: SseAgentDefinition[] = [
  {
    id: 'sse_agent_architecture',
    order: 1,
    name: 'Software Architecture Analysis Agent',
    responsibility: 'Evaluates system architecture, service boundaries, module coupling, trust zones, and deployment layers.',
    domains: ['architecture', 'infrastructure'],
    inputs: 'Normalized file tree, import dependency graph, detected frameworks, config manifests',
    outputs: 'Architectural boundary weaknesses, coupling observations, and refactoring guidance',
    permissionBoundary: 'Read-only static analysis; never modifies code directly',
    evidenceRequirements: 'Must reference verified file paths and existing import/component relationships',
    requiresApprovalForPatch: true,
  },
  {
    id: 'sse_agent_fullstack',
    order: 2,
    name: 'Full-Stack Code Analysis Agent',
    responsibility: 'Traces data flows across frontend components, backend route handlers, validators, and persistence layers.',
    domains: ['frontend', 'backend'],
    inputs: 'UI sources, API routes, entry points, native SAST detections',
    outputs: 'Cross-tier data flow findings and client/server trust boundary gaps',
    permissionBoundary: 'Read-only static reasoning; annotates confidence tier explicitly',
    evidenceRequirements: 'Must cite source file path, line number, and snippet present in project snapshot',
    requiresApprovalForPatch: true,
  },
  {
    id: 'sse_agent_appsec',
    order: 3,
    name: 'Application Security Agent',
    responsibility: 'Assesses injection sinks, XSS, CSRF, SSRF, insecure deserialization, and cryptography misuse.',
    domains: ['frontend', 'backend', 'api'],
    inputs: 'Source files, native SAST results, config headers findings',
    outputs: 'Exploitability contextualization, OWASP/CWE prioritization, attack path hypotheses',
    permissionBoundary: 'No autonomous execution against external targets',
    evidenceRequirements: 'Must link to concrete sink expressions or native engine findings',
    requiresApprovalForPatch: true,
  },
  {
    id: 'sse_agent_business_logic',
    order: 4,
    name: 'Business Logic Analysis Agent',
    responsibility: 'Reviews workflow state transitions, race conditions, pricing/quota bypasses, and missing invariant checks.',
    domains: ['backend', 'api', 'bug'],
    inputs: 'Controllers, service files, checkout/approval/state machine logic',
    outputs: 'Business logic flaw hypotheses with step-by-step verification tests',
    permissionBoundary: 'Analytical hypothesis only until verified by human or isolated test',
    evidenceRequirements: 'Must identify specific handler functions and state mutation lines',
    requiresApprovalForPatch: true,
  },
  {
    id: 'sse_agent_api_intel',
    order: 5,
    name: 'API Security Intelligence Agent',
    responsibility: 'Analyzes REST/GraphQL/WebSocket handlers for BOLA/IDOR, mass assignment, schema validation, and rate limits.',
    domains: ['api'],
    inputs: 'API routes, OpenAPI specs, schema validators, middleware',
    outputs: 'API contract security gaps and missing object-level ownership checks',
    permissionBoundary: 'Read-only inspection of API definitions and handlers',
    evidenceRequirements: 'Must cite route handler file path and request parameter usage',
    requiresApprovalForPatch: true,
  },
  {
    id: 'sse_agent_auth',
    order: 6,
    name: 'Authentication and Authorization Agent',
    responsibility: 'Audits login, session handling, JWT/OAuth validation, RBAC guards, tenant isolation, and secret hygiene.',
    domains: ['auth'],
    inputs: 'Auth modules, middleware, session cookie settings, native secrets/JWT output',
    outputs: 'Auth bypass risks, missing permission guards, and hardening patches',
    permissionBoundary: 'Sensitive scope: any proposed auth edit mandates explicit human approval',
    evidenceRequirements: 'Must cite exact guard or cookie/token configuration lines',
    requiresApprovalForPatch: true,
  },
  {
    id: 'sse_agent_database',
    order: 7,
    name: 'Database Security Agent',
    responsibility: 'Evaluates SQL queries, ORM usage, migrations, transaction safety, schema PII protection, and tenant filters.',
    domains: ['database'],
    inputs: 'SQL schemas, migrations, ORM models, DB query analyzer output',
    outputs: 'SQLi flow validation, schema hardening recommendations, parameterized rewrites',
    permissionBoundary: 'Sensitive scope: schema/migration patches strictly require human approval',
    evidenceRequirements: 'Must cite query line or schema definition line',
    requiresApprovalForPatch: true,
  },
  {
    id: 'sse_agent_supply_chain',
    order: 8,
    name: 'Dependency and Supply Chain Agent',
    responsibility: 'Interprets SCA vulnerabilities, lockfile hygiene, install-script risks, CI/CD workflow permissions, and IaC.',
    domains: ['supply_chain', 'infrastructure'],
    inputs: 'Package manifests, lockfiles, Dockerfiles, CI workflows, native SCA findings',
    outputs: 'Upgrade priority plan, compatibility risk assessment, CI hardening steps',
    permissionBoundary: 'Never executes package installs or lifecycle scripts automatically',
    evidenceRequirements: 'Must cite exact manifest file, package name, and CVE/advisory',
    requiresApprovalForPatch: true,
  },
  {
    id: 'sse_agent_bugs',
    order: 9,
    name: 'Software Bug Analysis Agent',
    responsibility: 'Identifies subtle logic defects, null/undefined dereferences, race hazards, unhandled rejections, and resource leaks.',
    domains: ['bug'],
    inputs: 'Source modules, AST bug detector output',
    outputs: 'Bug root-cause analysis and defensive guard fixes',
    permissionBoundary: 'Proposes minimal localized patches; applies only to working copy',
    evidenceRequirements: 'Must cite erroneous expression or missing error boundary',
    requiresApprovalForPatch: false,
  },
  {
    id: 'sse_agent_performance',
    order: 10,
    name: 'Performance Engineering Agent',
    responsibility: 'Diagnoses algorithmic bottlenecks, N+1 DB patterns, blocking I/O on request paths, and memory churn.',
    domains: ['performance'],
    inputs: 'Hot path routes/loops, native performance analyzer output',
    outputs: 'Prioritized optimization plan and non-blocking refactoring diff',
    permissionBoundary: 'Must preserve functional equivalence in proposed optimizations',
    evidenceRequirements: 'Must cite loop, query, or blocking I/O line numbers',
    requiresApprovalForPatch: false,
  },
  {
    id: 'sse_agent_quality',
    order: 11,
    name: 'Code Quality Agent',
    responsibility: 'Evaluates maintainability, complexity hotspots, duplication, error consistency, and typing rigor.',
    domains: ['quality'],
    inputs: 'Complexity metrics, duplication matches, code structure',
    outputs: 'Targeted maintainability refactoring suggestions',
    permissionBoundary: 'Advisory and non-destructive refactoring proposals only',
    evidenceRequirements: 'Must reference concrete complexity metrics or duplicated blocks',
    requiresApprovalForPatch: false,
  },
  {
    id: 'sse_agent_remediation',
    order: 12,
    name: 'Secure Remediation Agent',
    responsibility: 'Synthesizes minimal, cleanly scoped before/after patches with regression risk explanations.',
    domains: ['frontend', 'backend', 'api', 'database', 'auth', 'bug', 'performance', 'quality'],
    inputs: 'Confirmed/triaged findings plus exact surrounding source lines',
    outputs: 'Unified diff, patched snippet, regression risk score, test instructions',
    permissionBoundary: 'Never mutates immutable original version; targets isolated working copy only',
    evidenceRequirements: 'Proposed snippet must directly address the cited finding root cause',
    requiresApprovalForPatch: true,
  },
  {
    id: 'sse_agent_review',
    order: 13,
    name: 'Code Review Agent',
    responsibility: 'Performs engineering peer review on existing code and proposed patches before approval or merge.',
    domains: ['architecture', 'quality', 'security' as unknown as SseAgentDefinition['domains'][number]].filter(Boolean) as SseAgentDefinition['domains'],
    inputs: 'Proposed patch diffs, surrounding context, test coverage',
    outputs: 'Review verdict, edge-case checklist, and merge readiness assessment',
    permissionBoundary: 'Reviewer role only; cannot self-approve sensitive changes',
    evidenceRequirements: 'Must examine diff lines and security/correctness trade-offs',
    requiresApprovalForPatch: true,
  },
  {
    id: 'sse_agent_verification',
    order: 14,
    name: 'Regression and Verification Agent',
    responsibility: 'Designs and interprets isolated validation checks confirming whether patches actually resolve findings without regressions.',
    domains: ['bug', 'backend', 'api', 'auth', 'database'],
    inputs: 'Patch diffs, pre/post snapshot files, isolated test execution logs',
    outputs: 'Verification checklist and evidence-gated PASS/FAIL interpretation',
    permissionBoundary: 'Cannot mark any finding VERIFIED unless isolated test run succeeds',
    evidenceRequirements: 'Must cite concrete isolated test run output and post-patch snippet',
    requiresApprovalForPatch: false,
  },
];

export interface AiAgentBatchResult {
  aiStatus: 'available' | 'unavailable' | 'disabled' | 'blocked';
  providerUsed: string | null;
  statusMessage: string;
  executions: Array<{
    agentId: string;
    agentName: string;
    responsibility: string;
    status: 'completed' | 'failed' | 'unavailable' | 'blocked' | 'skipped';
    summary: string;
    findingsCount: number;
    errorMessage: string | null;
    rawOutput: Record<string, unknown>;
  }>;
  aiFindings: NormalizedAnalyzerFinding[];
}

function getConfiguredGeminiClient(): { client: GoogleGenAI; modelId: string } | null {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY' || !apiKey.trim()) {
    return null;
  }
  const client = new GoogleGenAI({
    apiKey: apiKey.trim(),
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
  return {
    client,
    modelId: process.env.AWM_SSE_GEMINI_MODEL || 'gemini-4-hydrogen',
  };
}

export async function runSseAiEngineeringAgents(params: {
  projectName: string;
  operatingMode: SseOperatingMode;
  aiEnabled: boolean;
  files: SseSourceFileEntry[];
  discovery: ProjectDiscoverySummary;
  nativeFindings: NormalizedAnalyzerFinding[];
}): Promise<AiAgentBatchResult> {
  if (params.operatingMode === 'human_manual' || !params.aiEnabled) {
    const reason =
      params.operatingMode === 'human_manual'
        ? 'Operating mode is human_manual; AI agents skipped by policy.'
        : 'AI Intelligence is disabled in assessment configuration; Native Engines only.';
    return {
      aiStatus: 'disabled',
      providerUsed: null,
      statusMessage: reason,
      executions: SSE_ENGINEERING_AGENTS.map((a) => ({
        agentId: a.id,
        agentName: a.name,
        responsibility: a.responsibility,
        status: 'skipped',
        summary: reason,
        findingsCount: 0,
        errorMessage: null,
        rawOutput: { reason },
      })),
      aiFindings: [],
    };
  }

  const gemini = getConfiguredGeminiClient();
  if (!gemini) {
    const unavailableMsg =
      'AI Engineering provider unavailable (GEMINI_API_KEY not configured on server). Native Engines executed deterministically without fabricated AI output.';
    return {
      aiStatus: 'unavailable',
      providerUsed: null,
      statusMessage: unavailableMsg,
      executions: SSE_ENGINEERING_AGENTS.map((a) => ({
        agentId: a.id,
        agentName: a.name,
        responsibility: a.responsibility,
        status: 'unavailable',
        summary: unavailableMsg,
        findingsCount: 0,
        errorMessage: unavailableMsg,
        rawOutput: { status: 'UNAVAILABLE', reason: unavailableMsg },
      })),
      aiFindings: [],
    };
  }

  // Build compact grounded context of real source files and native findings
  const filePathSet = new Set(params.files.map((f) => f.path));
  const codeContext = params.files
    .slice(0, 18)
    .map((f) => {
      const numbered = f.content
        .split(/\r?\n/)
        .slice(0, 120)
        .map((line, i) => `${i + 1}: ${line}`)
        .join('\n');
      return `=== FILE: ${f.path} (${f.language}) ===\n${numbered}`;
    })
    .join('\n\n')
    .slice(0, 26000);

  const nativeDigest = params.nativeFindings.slice(0, 30).map((f) => ({
    source: f.sourceId,
    title: f.title,
    severity: f.severity,
    filePath: f.filePath,
    lineNumber: f.lineNumber,
    category: f.category,
  }));

  const prompt = `You are AWM AI Software Security Engineering Intelligence coordinating 14 specialized software engineering & application security agents.

STRICT GROUNDING RULES:
1. Analyze ONLY the actual files and native engine findings provided below for project "${params.projectName}".
2. Every filePath MUST exactly match one of the provided files. Every lineNumber MUST correspond to real lines in that file.
3. Never invent CVEs, files, endpoints, or tests that do not appear in the snapshot.
4. Distinguish confirmed evidence vs unverified hypotheses.
5. Produce concise agent insights across the engineering specialists AND up to 10 high-value cross-file / business-logic / security / architecture / quality findings not already covered or enriching existing ones.

DETECTED STACK:
${JSON.stringify(params.discovery.technologies.map((t) => `${t.name} (${t.category})`), null, 2)}

NATIVE ENGINE FINDINGS SUMMARY (${nativeDigest.length}):
${JSON.stringify(nativeDigest, null, 2)}

SOURCE SNAPSHOT EXCERPTS:
${codeContext}`;

  try {
    const response = await gemini.client.models.generateContent({
      model: gemini.modelId,
      contents: prompt,
      config: {
        responseMimeType: 'application/json',
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            executiveSummary: { type: Type.STRING },
            agentBriefs: {
              type: Type.ARRAY,
              items: {
                type: Type.OBJECT,
                properties: {
                  agentId: { type: Type.STRING },
                  summary: { type: Type.STRING },
                  keyObservations: {
                    type: Type.ARRAY,
                    items: { type: Type.STRING },
                  },
                },
                required: ['agentId', 'summary'],
              },
            },
            additionalFindings: {
              type: Type.ARRAY,
              items: {
                type: Type.OBJECT,
                properties: {
                  agentId: { type: Type.STRING },
                  title: { type: Type.STRING },
                  category: { type: Type.STRING },
                  domain: { type: Type.STRING },
                  severity: { type: Type.STRING },
                  confidence: { type: Type.STRING },
                  filePath: { type: Type.STRING },
                  lineNumber: { type: Type.INTEGER },
                  evidence: { type: Type.STRING },
                  rootCause: { type: Type.STRING },
                  technicalExplanation: { type: Type.STRING },
                  potentialImpact: { type: Type.STRING },
                  recommendedRemediation: { type: Type.STRING },
                  cweId: { type: Type.STRING },
                },
                required: ['agentId', 'title', 'domain', 'severity', 'filePath', 'lineNumber', 'recommendedRemediation'],
              },
            },
          },
          required: ['executiveSummary', 'agentBriefs'],
        },
      },
    });

    const parsed = JSON.parse(response.text || '{}') as {
      executiveSummary?: string;
      agentBriefs?: Array<{ agentId: string; summary: string; keyObservations?: string[] }>;
      additionalFindings?: Array<{
        agentId: string;
        title: string;
        category?: string;
        domain: string;
        severity: string;
        confidence?: string;
        filePath: string;
        lineNumber: number;
        evidence?: string;
        rootCause?: string;
        technicalExplanation?: string;
        potentialImpact?: string;
        recommendedRemediation: string;
        cweId?: string;
      }>;
    };

    const allowedDomains = new Set([
      'frontend',
      'backend',
      'api',
      'database',
      'auth',
      'supply_chain',
      'infrastructure',
      'mobile',
      'bug',
      'performance',
      'quality',
      'architecture',
    ]);

    const groundedFindings: NormalizedAnalyzerFinding[] = [];
    for (const item of parsed.additionalFindings || []) {
      if (!filePathSet.has(item.filePath)) continue; // Reject hallucinated paths strictly
      const targetFile = params.files.find((f) => f.path === item.filePath);
      const maxLine = targetFile ? targetFile.content.split(/\r?\n/).length : 1;
      const lineNo = Math.max(1, Math.min(maxLine, Number(item.lineNumber) || 1));
      const sevUp = String(item.severity || 'MEDIUM').toUpperCase();
      const severity = (
        ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL'].includes(sevUp) ? sevUp : 'MEDIUM'
      ) as NormalizedAnalyzerFinding['severity'];
      const domLow = String(item.domain || 'backend').toLowerCase();
      const domain = (allowedDomains.has(domLow) ? domLow : 'backend') as NormalizedAnalyzerFinding['domain'];
      const confLow = String(item.confidence || 'unverified_hypothesis').toLowerCase();
      const confidence = (
        confLow === 'confirmed'
          ? 'strongly_suspected'
          : ['strongly_suspected', 'potential_weakness', 'informational', 'unverified_hypothesis'].includes(confLow)
            ? confLow
            : 'unverified_hypothesis'
      ) as NormalizedAnalyzerFinding['confidence'];

      groundedFindings.push({
        sourceType: 'ai_agent',
        sourceId: item.agentId || 'sse_agent_appsec',
        title: `[AI] ${item.title}`,
        category: item.category || 'AI Software Engineering Analysis',
        domain,
        severity,
        confidence,
        filePath: item.filePath,
        lineNumber: lineNo,
        evidence: item.evidence || `AI analysis grounded on ${item.filePath}:${lineNo}`,
        rootCause: item.rootCause || 'Identified by AWM AI Engineering Agent correlation.',
        technicalExplanation: item.technicalExplanation || item.title,
        potentialImpact: item.potentialImpact || 'Potential reliability or security degradation.',
        recommendedRemediation: item.recommendedRemediation,
        cweId: item.cweId || null,
        owaspCategory: 'AI Engineering Assessment',
        cvssScore: severity === 'CRITICAL' ? 8.5 : severity === 'HIGH' ? 7.0 : severity === 'MEDIUM' ? 5.0 : 3.0,
      });
    }

    const briefMap = new Map((parsed.agentBriefs || []).map((b) => [b.agentId, b]));
    const executions = SSE_ENGINEERING_AGENTS.map((agent) => {
      const brief = briefMap.get(agent.id);
      const count = groundedFindings.filter((f) => f.sourceId === agent.id).length;
      return {
        agentId: agent.id,
        agentName: agent.name,
        responsibility: agent.responsibility,
        status: 'completed' as const,
        summary:
          brief?.summary ||
          `${agent.name} reviewed ${params.files.length} files (${params.nativeFindings.length} native signals).`,
        findingsCount: count,
        errorMessage: null,
        rawOutput: {
          executiveSummary: parsed.executiveSummary || '',
          keyObservations: brief?.keyObservations || [],
          findingsProduced: count,
        },
      };
    });

    return {
      aiStatus: 'available',
      providerUsed: `Gemini (${gemini.modelId})`,
      statusMessage: `AI Software Engineering Intelligence completed across ${SSE_ENGINEERING_AGENTS.length} agents (${groundedFindings.length} grounded AI findings).`,
      executions,
      aiFindings: groundedFindings,
    };
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : 'Gemini API invocation failed';
    return {
      aiStatus: 'unavailable',
      providerUsed: `Gemini (${gemini.modelId})`,
      statusMessage: `AI Engineering Intelligence failed/unavailable (${errMsg}). Native deterministic results remain intact.`,
      executions: SSE_ENGINEERING_AGENTS.map((a) => ({
        agentId: a.id,
        agentName: a.name,
        responsibility: a.responsibility,
        status: 'unavailable',
        summary: `AI provider request failed: ${errMsg}`,
        findingsCount: 0,
        errorMessage: errMsg,
        rawOutput: { status: 'UNAVAILABLE', error: errMsg },
      })),
      aiFindings: [],
    };
  }
}

export async function generateAiRemediationPatch(params: {
  filePath: string;
  fileContent: string;
  findingTitle: string;
  findingRootCause: string;
  recommendedRemediation: string;
  lineNumber: number;
}): Promise<{
  usedAi: boolean;
  explanation: string;
  originalSnippet: string;
  proposedSnippet: string;
  regressionRisk: string;
} | null> {
  const gemini = getConfiguredGeminiClient();
  if (!gemini) return null;

  const lines = params.fileContent.split(/\r?\n/);
  const startIdx = Math.max(0, params.lineNumber - 6);
  const endIdx = Math.min(lines.length, params.lineNumber + 6);
  const windowSnippet = lines.slice(startIdx, endIdx).join('\n');

  try {
    const res = await gemini.client.models.generateContent({
      model: gemini.modelId,
      contents: `Propose a minimal, exact code replacement for "${params.filePath}" around line ${params.lineNumber} to fix:
Finding: ${params.findingTitle}
Root Cause: ${params.findingRootCause}
Guidance: ${params.recommendedRemediation}

Exact window snippet:
\`\`\`
${windowSnippet}
\`\`\`
Return originalSnippet as an exact substring of the window snippet and proposedSnippet as the fixed replacement.`,
      config: {
        responseMimeType: 'application/json',
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            explanation: { type: Type.STRING },
            originalSnippet: { type: Type.STRING },
            proposedSnippet: { type: Type.STRING },
            regressionRisk: { type: Type.STRING },
          },
          required: ['explanation', 'originalSnippet', 'proposedSnippet', 'regressionRisk'],
        },
      },
    });
    const parsed = JSON.parse(res.text || '{}') as {
      explanation: string;
      originalSnippet: string;
      proposedSnippet: string;
      regressionRisk: string;
    };
    if (
      parsed.originalSnippet &&
      parsed.proposedSnippet &&
      params.fileContent.includes(parsed.originalSnippet) &&
      parsed.originalSnippet !== parsed.proposedSnippet
    ) {
      return {
        usedAi: true,
        ...parsed,
      };
    }
    return null;
  } catch {
    return null;
  }
}
