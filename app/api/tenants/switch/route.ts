import { NextRequest, NextResponse } from 'next/server';
import { z } from 'zod';
import { getClientIp, requireAuth, switchSessionTenantContext } from '@/lib/auth';
import { writeAuditLog } from '@/lib/platform/jobs';

const SwitchSchema = z.object({
  organizationId: z.string().min(2).max(100),
  departmentId: z.string().min(2).max(100).nullable().optional(),
});

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const body = await req.json().catch(() => null);
  const parsed = SwitchSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Provide valid organizationId and optional departmentId.' }, { status: 400 });
  }

  try {
    const updatedUser = switchSessionTenantContext({
      user: auth.ctx.user,
      tokenHash: auth.ctx.tokenHash,
      organizationId: parsed.data.organizationId,
      departmentId: parsed.data.departmentId,
    });

    writeAuditLog({
      userId: updatedUser.id,
      userEmail: updatedUser.email,
      organizationId: updatedUser.organization_id || null,
      departmentId: updatedUser.department_id ?? null,
      action: 'TENANT_CONTEXT_SWITCHED',
      resourceType: 'session',
      details: {
        organizationId: updatedUser.organization_id,
        departmentId: updatedUser.department_id ?? null,
      },
      ipAddress: getClientIp(req),
    });

    return NextResponse.json({ user: updatedUser });
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Unable to switch tenant context.';
    const status = msg.toLowerCase().includes('access denied') ? 403 : 400;
    return NextResponse.json({ error: msg }, { status });
  }
}
