import { NextRequest, NextResponse } from 'next/server';
import crypto from 'node:crypto';
import { getClientIp, requireAuth } from '@/lib/auth';
import { getDb } from '@/lib/db';
import {
  MAX_BACKUP_ARTIFACT_BYTES,
  verifyEncryptedBackupInIsolation,
} from '@/lib/db/secure-backup';
import { writeAuditLog } from '@/lib/platform/jobs';
import { isPlatformSuperAdmin } from '@/lib/tenant/rbac';

const noStoreHeaders = { 'Cache-Control': 'no-store, private', 'X-Content-Type-Options': 'nosniff' };

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'admin');
  if (auth.errorResponse) return auth.errorResponse;
  if (!isPlatformSuperAdmin(auth.ctx.user)) {
    return NextResponse.json(
      { error: 'Platform Super Admin privileges required to verify a full multi-tenant database restore.' },
      { status: 403, headers: noStoreHeaders }
    );
  }

  const declaredLength = Number(req.headers.get('content-length') || 0);
  if (declaredLength > MAX_BACKUP_ARTIFACT_BYTES) {
    return NextResponse.json(
      { error: 'Encrypted backup exceeds the accepted size limit.' },
      { status: 413, headers: noStoreHeaders }
    );
  }

  let artifact: Buffer;
  try {
    artifact = Buffer.from(await req.arrayBuffer());
  } catch {
    return NextResponse.json(
      { error: 'Unable to read encrypted backup artifact.' },
      { status: 400, headers: noStoreHeaders }
    );
  }
  if (artifact.byteLength === 0 || artifact.byteLength > MAX_BACKUP_ARTIFACT_BYTES) {
    return NextResponse.json(
      { error: 'Encrypted backup is empty or exceeds the accepted size limit.' },
      { status: 413, headers: noStoreHeaders }
    );
  }

  const baseAudit = {
    userId: auth.ctx.user.id,
    userEmail: auth.ctx.user.email,
    organizationId: auth.ctx.user.organization_id,
    resourceType: 'database',
    resourceId: 'isolated_restore_verification',
    ipAddress: getClientIp(req),
  };

  try {
    const verification = verifyEncryptedBackupInIsolation(artifact);
    const db = getDb();
    db.prepare(`
      INSERT INTO backup_artifacts (
        id, organization_id, department_id, sha256, key_version, artifact_size,
        plaintext_size, status, created_by, expires_at, source, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 'VERIFIED', ?, NULL, 'isolated_restore_verify', ?, ?)
    `).run(
      crypto.randomUUID(),
      auth.ctx.user.organization_id || 'org-default-enterprise',
      auth.ctx.user.department_id ?? null,
      verification.sha256,
      verification.keyVersion,
      artifact.byteLength,
      verification.plaintextBytes,
      auth.ctx.user.email,
      new Date().toISOString(),
      new Date().toISOString()
    );
    writeAuditLog({
      ...baseAudit,
      action: 'DATABASE_RESTORE_VERIFIED',
      details: {
        artifactBytes: artifact.byteLength,
        plaintextBytes: verification.plaintextBytes,
        sha256: verification.sha256,
        keyVersion: verification.keyVersion,
        sourceSchemaVersion: verification.sourceSchemaVersion,
        restoredSchemaVersion: verification.schemaVersion,
        integrity: verification.integrity,
        foreignKeyViolations: verification.foreignKeyViolations,
        tenantIsolation: verification.tenantIsolation,
        tableCounts: verification.tableCounts,
      },
    });
    return NextResponse.json({ verification }, { headers: noStoreHeaders });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Backup restore verification failed.';
    try {
      const db = getDb();
      db.prepare(`
        INSERT INTO backup_artifacts (
          id, organization_id, department_id, sha256, key_version, artifact_size,
          plaintext_size, status, created_by, expires_at, source, created_at, updated_at
        ) VALUES (?, ?, ?, ?, 0, ?, 0, 'VERIFICATION_FAILED', ?, NULL,
                  'isolated_restore_verify', ?, ?)
      `).run(
        crypto.randomUUID(),
        auth.ctx.user.organization_id || 'org-default-enterprise',
        auth.ctx.user.department_id ?? null,
        crypto.createHash('sha256').update(artifact).digest('hex'),
        artifact.byteLength,
        auth.ctx.user.email,
        new Date().toISOString(),
        new Date().toISOString()
      );
    } catch {
      // Audit and catalog remain best-effort only after a failed restore verification.
    }
    writeAuditLog({
      ...baseAudit,
      action: 'DATABASE_RESTORE_VERIFICATION_FAILED',
      details: {
        artifactBytes: artifact.byteLength,
        errorCode: message.split(':', 1)[0].slice(0, 80),
      },
    });
    const status = message.startsWith('BACKUP_KEY_UNAVAILABLE')
      ? 503
      : message.startsWith('BACKUP_SIZE_LIMIT') || message.startsWith('BACKUP_SIZE_INVALID')
        ? 413
        : 400;
    return NextResponse.json(
      { error: message.startsWith('BACKUP_') ? message : 'Backup restore verification failed.' },
      { status, headers: noStoreHeaders }
    );
  }
}
