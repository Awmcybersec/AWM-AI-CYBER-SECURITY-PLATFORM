import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { NextRequest, NextResponse } from 'next/server';
import { getClientIp, requireAuth } from '@/lib/auth';
import {
  backupDatabaseToFile,
  pruneDatabaseRetention,
  verifyDatabaseIntegrity,
} from '@/lib/db';
import { verifyAuditLogChain, writeAuditLog } from '@/lib/platform/jobs';
import { toSafePublicError } from '@/lib/security/errors';
import { isPlatformSuperAdmin } from '@/lib/tenant/rbac';

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'admin');
  if (auth.errorResponse) return auth.errorResponse;
  if (!isPlatformSuperAdmin(auth.ctx.user)) {
    return NextResponse.json(
      { error: 'Platform Super Admin privileges required to export the full multi-tenant database.' },
      { status: 403 }
    );
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'awm-backup-'));
  const backupPath = path.join(tmpDir, `awm-backup-${Date.now()}.db`);

  try {
    backupDatabaseToFile(backupPath);
    const bytes = fs.readFileSync(backupPath);

    writeAuditLog({
      userId: auth.ctx.user.id,
      userEmail: auth.ctx.user.email,
      organizationId: auth.ctx.user.organization_id,
      action: 'DATABASE_BACKUP_EXPORTED',
      resourceType: 'database',
      details: { sizeBytes: bytes.byteLength },
      ipAddress: getClientIp(req),
    });

    return new NextResponse(bytes, {
      status: 200,
      headers: {
        'Content-Type': 'application/vnd.sqlite3',
        'Content-Disposition': `attachment; filename="awm-platform-backup-${new Date().toISOString().slice(0, 10)}.db"`,
        'Cache-Control': 'no-store',
      },
    });
  } catch (err) {
    return NextResponse.json(
      { error: toSafePublicError(err, 'Failed to export database backup', 'backup_export_error') },
      { status: 500 }
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'admin');
  if (auth.errorResponse) return auth.errorResponse;
  if (!isPlatformSuperAdmin(auth.ctx.user)) {
    return NextResponse.json(
      { error: 'Platform Super Admin privileges required for platform database maintenance.' },
      { status: 403 }
    );
  }

  const body = await req.json().catch(() => null);
  const action = String(body?.action || '');

  try {
    if (action === 'verify') {
      const dbIntegrity = verifyDatabaseIntegrity();
      const auditChain = verifyAuditLogChain();
      return NextResponse.json({ dbIntegrity, auditChain });
    }

    if (action === 'prune') {
      const days = body?.daysToKeep !== undefined ? Number(body.daysToKeep) : 30;
      const result = pruneDatabaseRetention(Number.isFinite(days) ? Math.max(1, Math.min(365, days)) : 30);
      writeAuditLog({
        userId: auth.ctx.user.id,
        userEmail: auth.ctx.user.email,
        action: 'DATABASE_RETENTION_PRUNED',
        resourceType: 'database',
        details: result,
        ipAddress: getClientIp(req),
      });
      return NextResponse.json({ ok: true, result });
    }

    return NextResponse.json({ error: 'Unsupported admin database action' }, { status: 400 });
  } catch (err) {
    return NextResponse.json(
      { error: toSafePublicError(err, 'Database maintenance action failed', 'backup_action_error') },
      { status: 400 }
    );
  }
}
