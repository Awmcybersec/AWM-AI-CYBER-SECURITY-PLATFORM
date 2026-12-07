import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { NextRequest, NextResponse } from 'next/server';
import { getClientIp, requireAuth } from '@/lib/auth';
import { getEngagementById } from '@/lib/intelligence/assets-and-paths';
import { writeAuditLog } from '@/lib/platform/jobs';
import { getPersistentKaliHomeDir, KALI_GID, KALI_UID } from '@/lib/runtime/kali-managed';
import { getEngagementWorkspaceRoot } from '@/lib/runtime/local-executor';
import { toSafePublicError } from '@/lib/security/errors';
import { checkEngineResourceAccess, getTenantScope } from '@/lib/tenant/rbac';
import type { UserRecord } from '@/lib/types';

const MAX_UPLOAD_BYTES = 20 * 1024 * 1024;
const MAX_DOWNLOAD_BYTES = 50 * 1024 * 1024;

function resolveBaseRoot(
  user: UserRecord,
  scope: string | null,
  engagementId: string | null
): {
  baseDir: string;
  label: string;
} {
  const tenantScope = getTenantScope(user);
  const safeOrg = tenantScope.organizationId.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 48) || 'tenant';

  if (scope === 'workspace') {
    const cleanedEng = engagementId?.trim() || null;
    if (cleanedEng) {
      const access = checkEngineResourceAccess(user, { engagementId: cleanedEng });
      if (!access.allowed) {
        throw new Error(access.reason || 'Cross-organization tenant isolation blocks workspace access.');
      }
    }
    const safeEng =
      cleanedEng ||
      getEngagementById(null, tenantScope.organizationId)?.id ||
      (tenantScope.organizationId === 'org-default-enterprise' ? 'engagement-local-lab' : `tenant-${safeOrg}`);
    return {
      baseDir: getEngagementWorkspaceRoot(safeEng),
      label: `/workspace/${safeEng.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 64) || 'default'}`,
    };
  }

  const rootHome = getPersistentKaliHomeDir();
  if (tenantScope.organizationId === 'org-default-enterprise' && !tenantScope.departmentId) {
    return {
      baseDir: rootHome,
      label: '/home/awmkali',
    };
  }

  const tenantHome = path.resolve(
    rootHome,
    'tenants',
    tenantScope.departmentId ? `${safeOrg}_${tenantScope.departmentId.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 32)}` : safeOrg
  );
  if (!fs.existsSync(tenantHome)) {
    fs.mkdirSync(tenantHome, { recursive: true });
  }
  return {
    baseDir: tenantHome,
    label: `/home/awmkali/tenants/${safeOrg}`,
  };
}

function resolveConfinedPath(baseDir: string, requestedRel: string): string {
  if (requestedRel.includes('\0')) {
    throw new Error('Invalid null byte in path');
  }
  const normalizedRel = requestedRel.replace(/\\/g, '/').replace(/^\/+/, '');
  const segments = normalizedRel.split('/').filter(Boolean);
  if (segments.some((s) => s === '.' || s === '..')) {
    throw new Error('Path traversal is prohibited');
  }

  const realRoot = fs.realpathSync(baseDir);
  const candidate = path.resolve(realRoot, normalizedRel);
  if (candidate !== realRoot && !candidate.startsWith(realRoot + path.sep)) {
    throw new Error('Resolved path escapes allowed Kali directory boundary');
  }

  if (fs.existsSync(candidate)) {
    const realTarget = fs.realpathSync(candidate);
    if (realTarget !== realRoot && !realTarget.startsWith(realRoot + path.sep)) {
      throw new Error('Symlink target escapes allowed Kali directory boundary');
    }
    return realTarget;
  }

  // Verify existing parent directory realpath before creating new file
  const parentDir = path.dirname(candidate);
  if (fs.existsSync(parentDir)) {
    const realParent = fs.realpathSync(parentDir);
    if (realParent !== realRoot && !realParent.startsWith(realRoot + path.sep)) {
      throw new Error('Parent path escapes allowed Kali directory boundary');
    }
  }
  return candidate;
}

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'lead_analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const { searchParams } = new URL(req.url);
  const scope = searchParams.get('scope');
  const engagementId = searchParams.get('engagementId');
  const downloadRel = searchParams.get('download');
  const dirRel = searchParams.get('path') || '';

  if (engagementId) {
    const access = checkEngineResourceAccess(auth.ctx.user, { engagementId });
    if (!access.allowed) {
      return NextResponse.json({ error: access.reason }, { status: 403 });
    }
  }

  try {
    const { baseDir, label } = resolveBaseRoot(auth.ctx.user, scope, engagementId);

    if (downloadRel) {
      const targetFile = resolveConfinedPath(baseDir, downloadRel);
      const stat = fs.statSync(targetFile);
      if (!stat.isFile()) {
        return NextResponse.json({ error: 'Target is not a downloadable regular file' }, { status: 400 });
      }
      if (stat.size > MAX_DOWNLOAD_BYTES) {
        return NextResponse.json({ error: 'File exceeds 50 MB download limit' }, { status: 413 });
      }
      const bytes = fs.readFileSync(targetFile);
      const fileName = path.basename(targetFile).replace(/["\r\n]/g, '_');
      return new NextResponse(bytes, {
        status: 200,
        headers: {
          'Content-Type': 'application/octet-stream',
          'Content-Disposition': `attachment; filename="${fileName}"`,
          'Cache-Control': 'no-store',
        },
      });
    }

    const targetDir = resolveConfinedPath(baseDir, dirRel);
    if (!fs.existsSync(targetDir) || !fs.statSync(targetDir).isDirectory()) {
      return NextResponse.json({ error: 'Requested directory does not exist' }, { status: 404 });
    }

    const realRoot = fs.realpathSync(baseDir);
    const currentRel = path.relative(realRoot, targetDir).replace(/\\/g, '/');

    const entries = fs
      .readdirSync(targetDir, { withFileTypes: true })
      .filter((d) => !d.name.startsWith('.vnc'))
      .map((d) => {
        const full = path.join(targetDir, d.name);
        let size = 0;
        let mtime = '';
        let type: 'dir' | 'file' | 'other' = d.isDirectory() ? 'dir' : d.isFile() ? 'file' : 'other';
        try {
          const st = fs.lstatSync(full);
          if (st.isSymbolicLink()) type = 'other';
          size = st.size;
          mtime = st.mtime.toISOString();
        } catch {
          // ignore
        }
        return {
          name: d.name,
          relPath: currentRel ? `${currentRel}/${d.name}` : d.name,
          type,
          size,
          mtime,
        };
      })
      .filter((e) => e.type === 'dir' || e.type === 'file')
      .sort((a, b) => (a.type === b.type ? a.name.localeCompare(b.name) : a.type === 'dir' ? -1 : 1));

    return NextResponse.json({
      scope: scope === 'workspace' ? 'workspace' : 'home',
      rootLabel: label,
      currentPath: currentRel,
      entries,
    });
  } catch (err) {
    return NextResponse.json(
      { error: toSafePublicError(err, 'Failed to inspect Kali files', 'kali_files_get_error') },
      { status: 400 }
    );
  }
}

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'lead_analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const tenantScope = getTenantScope(auth.ctx.user);

  try {
    const formData = await req.formData();
    const scope = typeof formData.get('scope') === 'string' ? String(formData.get('scope')) : 'home';
    const engagementId =
      typeof formData.get('engagementId') === 'string' ? String(formData.get('engagementId')) : null;
    const targetDirRel = typeof formData.get('path') === 'string' ? String(formData.get('path')) : '';
    const fileEntry = formData.get('file');

    if (engagementId) {
      const access = checkEngineResourceAccess(auth.ctx.user, { engagementId });
      if (!access.allowed) {
        return NextResponse.json({ error: access.reason }, { status: 403 });
      }
    }

    if (!(fileEntry instanceof File)) {
      return NextResponse.json({ error: 'Multipart field "file" is required' }, { status: 400 });
    }
    if (fileEntry.size <= 0 || fileEntry.size > MAX_UPLOAD_BYTES) {
      return NextResponse.json(
        { error: 'File must be between 1 byte and 20 MB' },
        { status: 413 }
      );
    }

    const safeFileName = path.basename(fileEntry.name || 'upload.bin').replace(/[^a-zA-Z0-9._-]/g, '_');
    if (!safeFileName || safeFileName === '.' || safeFileName === '..') {
      return NextResponse.json({ error: 'Invalid upload filename' }, { status: 400 });
    }

    const { baseDir, label } = resolveBaseRoot(auth.ctx.user, scope, engagementId);
    const destDir = resolveConfinedPath(baseDir, targetDirRel);
    if (!fs.existsSync(destDir) || !fs.statSync(destDir).isDirectory()) {
      return NextResponse.json({ error: 'Destination directory does not exist' }, { status: 404 });
    }

    const destPath = resolveConfinedPath(baseDir, targetDirRel ? `${targetDirRel}/${safeFileName}` : safeFileName);
    const buf = Buffer.from(await fileEntry.arrayBuffer());
    fs.writeFileSync(destPath, buf);
    try {
      spawnSync('chown', [`${KALI_UID}:${KALI_GID}`, destPath], { timeout: 1500 });
    } catch {
      // ignore
    }

    const relPath = path.relative(fs.realpathSync(baseDir), destPath).replace(/\\/g, '/');
    writeAuditLog({
      userId: auth.ctx.user.id,
      userEmail: auth.ctx.user.email,
      organizationId: tenantScope.organizationId,
      departmentId: tenantScope.departmentId,
      action: 'KALI_DESKTOP_FILE_UPLOADED',
      resourceType: 'kali_files',
      resourceId: `${label}/${relPath}`,
      details: { sizeBytes: buf.byteLength },
      ipAddress: getClientIp(req),
    });

    return NextResponse.json({
      ok: true,
      fileName: safeFileName,
      relPath,
      sizeBytes: buf.byteLength,
      kaliPath: `${label}/${relPath}`,
    });
  } catch (err) {
    return NextResponse.json(
      { error: toSafePublicError(err, 'Failed to upload file into Kali workspace', 'kali_files_post_error') },
      { status: 400 }
    );
  }
}
