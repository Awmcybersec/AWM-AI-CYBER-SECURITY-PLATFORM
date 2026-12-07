import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { requirePermission } from '@/lib/auth';
import {
  configureTelecomProvider,
  createTelecomCaseRequest,
  decideTelecomCaseApproval,
  importAndAnalyzeTelecomCdr,
  listTelecomWorkspace,
  rotateTelecomSecrets,
} from '@/lib/telecom/service';

const TelecomActionSchema = z.discriminatedUnion('action', [
  z.object({
    action: z.literal('configure_provider'),
    name: z.string().min(2).max(120),
    endpointUrl: z.string().min(4).max(300),
    authScheme: z.string().min(2).max(40),
    apiCredential: z.string().max(500).optional(),
  }),
  z.object({
    action: z.literal('rotate_secrets'),
  }),
  z.object({
    action: z.literal('create_case'),
    caseId: z.string().nullable().optional(),
    phoneOrImsi: z.string().min(3).max(80),
    carrierName: z.string().min(2).max(100),
    requestType: z.enum(['subscriber_metadata_import', 'official_data_request', 'cell_site_record_import']),
    legalAuthReference: z.string().min(2).max(160),
    purpose: z.string().min(4).max(500),
    supervisorEmail: z.string().email().optional().or(z.literal('')),
    importedRecords: z.array(z.record(z.string(), z.unknown())).max(50).optional(),
    isSyntheticFixture: z.boolean().optional(),
  }),
  z.object({
    action: z.literal('import_cdr'),
    caseId: z.string().nullable().optional(),
    phoneOrImsi: z.string().min(3).max(80),
    carrierName: z.string().min(2).max(100),
    legalAuthReference: z.string().min(2).max(160),
    purpose: z.string().min(4).max(500),
    filename: z.string().min(1).max(200),
    rawContent: z.string().min(4).max(500_000),
    format: z.enum(['auto', 'csv', 'json']).optional(),
  }),
  z.object({
    action: z.literal('decide_approval'),
    telecomCaseId: z.string().min(2),
    decision: z.enum(['approved', 'rejected']),
    note: z.string().max(400).optional(),
  }),
]);

export async function GET(req: NextRequest) {
  const auth = requirePermission(req, 'view_module', 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const data = listTelecomWorkspace(auth.ctx.user);
  return NextResponse.json(data);
}

export async function POST(req: NextRequest) {
  const body = await req.json().catch(() => null);
  const parsed = TelecomActionSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid telecom governance payload.' }, { status: 400 });
  }

  try {
    const p = parsed.data;
    if (p.action === 'configure_provider') {
      const auth = requirePermission(req, 'manage_integrations', 'lead_analyst');
      if (auth.errorResponse) return auth.errorResponse;
      const provider = configureTelecomProvider({
        actor: auth.ctx.user,
        name: p.name,
        endpointUrl: p.endpointUrl,
        authScheme: p.authScheme,
        apiCredential: p.apiCredential,
      });
      return NextResponse.json({ provider }, { status: 201 });
    }

    if (p.action === 'rotate_secrets') {
      const auth = requirePermission(req, 'manage_credentials', 'admin');
      if (auth.errorResponse) return auth.errorResponse;
      const rotation = rotateTelecomSecrets(auth.ctx.user);
      return NextResponse.json({ rotation });
    }

    if (p.action === 'decide_approval') {
      const auth = requirePermission(req, 'approve_operation', 'lead_analyst');
      if (auth.errorResponse) return auth.errorResponse;
      const telecomCase = decideTelecomCaseApproval({
        actor: auth.ctx.user,
        telecomCaseId: p.telecomCaseId,
        decision: p.decision,
        note: p.note,
      });
      return NextResponse.json({ telecomCase });
    }

    if (p.action === 'import_cdr') {
      const auth = requirePermission(req, 'create_investigation', 'analyst');
      if (auth.errorResponse) return auth.errorResponse;
      const result = importAndAnalyzeTelecomCdr({
        actor: auth.ctx.user,
        caseId: p.caseId,
        phoneOrImsi: p.phoneOrImsi,
        carrierName: p.carrierName,
        legalAuthReference: p.legalAuthReference,
        purpose: p.purpose,
        filename: p.filename,
        rawContent: p.rawContent,
        format: p.format,
      });
      return NextResponse.json(result, { status: 201 });
    }

    const auth = requirePermission(req, 'create_investigation', 'analyst');
    if (auth.errorResponse) return auth.errorResponse;
    const telecomCase = createTelecomCaseRequest({
      actor: auth.ctx.user,
      caseId: p.caseId,
      phoneOrImsi: p.phoneOrImsi,
      carrierName: p.carrierName,
      requestType: p.requestType,
      legalAuthReference: p.legalAuthReference,
      purpose: p.purpose,
      supervisorEmail: p.supervisorEmail || null,
      importedRecords: p.importedRecords,
      isSyntheticFixture: p.isSyntheticFixture,
    });
    return NextResponse.json({ telecomCase }, { status: 201 });
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Telecom workflow failed.';
    const lower = msg.toLowerCase();
    const status = msg.includes('TELECOM_KEY_UNCONFIGURED') || msg.includes('NOT CONFIGURED (503)')
      ? 503
      : lower.includes('policy violation') ||
          lower.includes('403') ||
          lower.includes('missing') ||
          lower.includes('requires') ||
          lower.includes('access denied') ||
          lower.includes('revoked') ||
          lower.includes('expired') ||
          lower.includes('isolation')
        ? 403
        : 400;
    return NextResponse.json({ error: msg }, { status });
  }
}
