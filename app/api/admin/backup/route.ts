import { NextRequest, NextResponse } from 'next/server';
import crypto from 'node:crypto';
import { getClientIp, requireAuth } from '@/lib/auth';
import {
  getDb,
  pruneDatabaseRetention,
  verifyDatabaseIntegrity,
} from '@/lib/db';
import { createEncryptedDatabaseBackup } from '@/lib/db/secure-backup';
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

  try {
    const backup = createEncryptedDatabaseBackup();
    const db = getDb();
    const now = new Date();
    const retentionDays = 30;
    const expiresAt = new Date(now.getTime() + retentionDays * 86400_000).toISOString();
    db.prepare(`
      INSERT INTO backup_artifacts (
        id, organization_id, department_id, sha256, key_version, artifact_size,
        plaintext_size, status, created_by, expires_at, source, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 'EXPORTED', ?, ?, 'admin_api', ?, ?)
    `).run(
      crypto.randomUUID(),
      auth.ctx.user.organization_id || 'org-default-enterprise',
      auth.ctx.user.department_id ?? null,
      backup.sha256,
      backup.keyVersion,
      backup.artifactBytes,
      backup.plaintextBytes,
      auth.ctx.user.email,
      expiresAt,
      now.toISOString(),
      now.toISOString()
    );

    writeAuditLog({
      userId: auth.ctx.user.id,
      userEmail: auth.ctx.user.email,
      organizationId: auth.ctx.user.organization_id,
      action: 'DATABASE_BACKUP_EXPORTED',
      resourceType: 'database',
      details: {
        artifactBytes: backup.artifactBytes,
        plaintextBytes: backup.plaintextBytes,
        sha256: backup.sha256,
        keyVersion: backup.keyVersion,
        encrypted: true,
      },
      ipAddress: getClientIp(req),
    });

    return new NextResponse(new Uint8Array(backup.artifact), {
      status: 200,
      headers: {
        'Content-Type': 'application/vnd.awm.encrypted-backup',
        'Content-Disposition': `attachment; filename="awm-platform-backup-${new Date().toISOString().slice(0, 10)}.awmbackup"`,
        'Cache-Control': 'no-store, private',
        Pragma: 'no-cache',
        'X-Content-Type-Options': 'nosniff',
      },
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : '';
    writeAuditLog({
      userId: auth.ctx.user.id,
      userEmail: auth.ctx.user.email,
      organizationId: auth.ctx.user.organization_id,
      action: 'DATABASE_BACKUP_EXPORT_FAILED',
      resourceType: 'database',
      details: { errorCode: message.split(':', 1)[0].slice(0, 80) || 'BACKUP_EXPORT_FAILED' },
      ipAddress: getClientIp(req),
    });
    return NextResponse.json(
      {
        error: message.startsWith('BACKUP_') || message.startsWith('SECRET_KEY_VERSION_INVALID')
          ? message
          : toSafePublicError(err, 'Failed to export encrypted database backup', 'backup_export_error'),
      },
      {
        status: message.startsWith('BACKUP_KEY_UNAVAILABLE') || message.startsWith('SECRET_KEY_VERSION_INVALID')
          ? 503
          : message.startsWith('BACKUP_SIZE_LIMIT')
            ? 413
            : 500,
      }
    );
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
      const db = getDb();
      const cutoff = new Date(
        Date.now() - (Number.isFinite(days) ? Math.max(1, Math.min(365, days)) : 30) * 86400_000
      ).toISOString();
      const expired = db
        .prepare(
          `UPDATE backup_artifacts
           SET status = 'EXPIRED', updated_at = ?
           WHERE expires_at IS NOT NULL AND expires_at < ? AND status NOT IN ('EXPIRED', 'DELETED')`
        )
        .run(new Date().toISOString(), new Date().toISOString());
      const catalogPruned = db
        .prepare(
          `DELETE FROM backup_artifacts
           WHERE status IN ('EXPIRED', 'DELETED') AND updated_at < ?`
        )
        .run(cutoff);
      writeAuditLog({
        userId: auth.ctx.user.id,
        userEmail: auth.ctx.user.email,
        action: 'DATABASE_RETENTION_PRUNED',
        resourceType: 'database',
        details: {
          ...result,
          backupCatalogExpired: Number(expired.changes || 0),
          backupCatalogPruned: Number(catalogPruned.changes || 0),
        },
        ipAddress: getClientIp(req),
      });
      return NextResponse.json({
        ok: true,
        result: {
          ...result,
          backupCatalogExpired: Number(expired.changes || 0),
          backupCatalogPruned: Number(catalogPruned.changes || 0),
        },
      });
    }

    if (action === 'catalog') {
      const db = getDb();
      const rows = db
        .prepare(
          `SELECT id, organization_id, department_id, sha256, key_version, artifact_size,
                  plaintext_size, status, created_by, expires_at, source, created_at, updated_at
           FROM backup_artifacts
           ORDER BY created_at DESC LIMIT 100`
        )
        .all();
      return NextResponse.json({ ok: true, catalog: rows }, {
        headers: { 'Cache-Control': 'no-store, private', 'X-Content-Type-Options': 'nosniff' },
      });
    }

    return NextResponse.json({ error: 'Unsupported admin database action' }, { status: 400 });
  } catch (err) {
    return NextResponse.json(
      { error: toSafePublicError(err, 'Database maintenance action failed', 'backup_action_error') },
      { status: 400 }
    );
  }
}
