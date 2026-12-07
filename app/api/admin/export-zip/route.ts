import fs from 'node:fs';
import path from 'node:path';
import JSZip from 'jszip';
import { NextRequest, NextResponse } from 'next/server';
import { getClientIp, requireAuth } from '@/lib/auth';
import { writeAuditLog } from '@/lib/platform/jobs';
import { getAwmProjectRoot } from '@/lib/runtime/local-executor';
import { toSafePublicError } from '@/lib/security/errors';
import { isPlatformSuperAdmin } from '@/lib/tenant/rbac';

const EXCLUDED_DIRS = new Set([
  'node_modules',
  '.next',
  '.next-dev',
  '.git',
  'dist',
  '.cache',
  '.mozilla',
  'data',
  '.ssh',
  '.aws',
  '.gnupg',
]);

const EXCLUDED_RELATIVE_PATHS = new Set([
  'tsconfig.tsbuildinfo',
  'data/kali-home/.cache',
  'data/kali-home/.mozilla',
  'data/kali-home/.vnc',
  'data/kali-rootfs',
]);

function shouldExcludeEntry(relPosix: string, name: string): boolean {
  if (EXCLUDED_DIRS.has(name)) return true;
  if (EXCLUDED_RELATIVE_PATHS.has(relPosix)) return true;
  if (name === '.env' || name.startsWith('.env.')) return true;
  if (
    /\.(?:pem|key|p12|pfx|jks|keystore|kdbx|sqlite|sqlite3|db)$/i.test(name) ||
    /^(?:id_rsa|id_ed25519|credentials(?:\..*)?|service-account(?:\..*)?|\.npmrc|\.netrc|\.pypirc)$/i.test(name)
  ) {
    return true;
  }
  if (relPosix.startsWith('data/awm-platform.db')) return true;
  if (relPosix.startsWith('data/kali-rootfs/')) return true;
  if (relPosix.endsWith('.db-wal') || relPosix.endsWith('.db-shm')) return true;
  return false;
}

function addDirectoryToZip(zip: JSZip, rootDir: string, currentDir: string, stats: { files: number; bytes: number }) {
  const entries = fs.readdirSync(currentDir, { withFileTypes: true });
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue;
    const fullPath = path.join(currentDir, entry.name);
    const relPosix = path.relative(rootDir, fullPath).replace(/\\/g, '/');
    if (shouldExcludeEntry(relPosix, entry.name)) continue;

    if (entry.isDirectory()) {
      addDirectoryToZip(zip, rootDir, fullPath, stats);
    } else if (entry.isFile()) {
      const content = fs.readFileSync(fullPath);
      zip.file(relPosix, content, { binary: true });
      stats.files += 1;
      stats.bytes += content.byteLength;
    }
  }
}

export async function GET(req: NextRequest) {
  const auth = requireAuth(req, 'admin');
  if (auth.errorResponse) return auth.errorResponse;
  if (!isPlatformSuperAdmin(auth.ctx.user)) {
    return NextResponse.json(
      { error: 'Platform Super Admin privileges required to export platform source archives.' },
      { status: 403 }
    );
  }

  try {
    const projectRoot = getAwmProjectRoot();
    const zip = new JSZip();
    const stats = { files: 0, bytes: 0 };
    addDirectoryToZip(zip, projectRoot, projectRoot, stats);

    const archiveBuf = await zip.generateAsync({
      type: 'nodebuffer',
      compression: 'DEFLATE',
      compressionOptions: { level: 6 },
    });

    writeAuditLog({
      userId: auth.ctx.user.id,
      userEmail: auth.ctx.user.email,
      action: 'PROJECT_ZIP_EXPORTED',
      resourceType: 'project_archive',
      details: { fileCount: stats.files, rawBytes: stats.bytes, archiveBytes: archiveBuf.byteLength },
      ipAddress: getClientIp(req),
    });

    const stamp = new Date().toISOString().slice(0, 10);
    return new NextResponse(new Uint8Array(archiveBuf), {
      status: 200,
      headers: {
        'Content-Type': 'application/zip',
        'Content-Disposition': `attachment; filename="awm-ai-cyber-security-platform-${stamp}.zip"`,
        'X-Archive-Files': String(stats.files),
        'Cache-Control': 'no-store, private',
        'X-Content-Type-Options': 'nosniff',
      },
    });
  } catch (err) {
    return NextResponse.json(
      { error: toSafePublicError(err, 'Failed to build project ZIP archive', 'export_zip_error') },
      { status: 500 }
    );
  }
}
