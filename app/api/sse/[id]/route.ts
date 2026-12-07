import { NextRequest, NextResponse } from 'next/server';
import JSZip from 'jszip';
import { requireAuth } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { writeAuditLog } from '@/lib/platform/jobs';
import { hasPermission } from '@/lib/tenant/rbac';
import {
  getAuthorizedSseProject,
  getSseWorkspaceOverview,
  getVersionFiles,
} from '@/lib/sse/service';

function mapErrorStatus(msg: string): number {
  if (msg.startsWith('FORBIDDEN:')) return 403;
  if (msg.startsWith('NOT_FOUND:')) return 404;
  return 400;
}

export async function GET(
  req: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  const auth = requireAuth(req, 'viewer');
  if (auth.errorResponse) return auth.errorResponse;

  const { id } = await context.params;
  const action = req.nextUrl.searchParams.get('download');
  const versionId = req.nextUrl.searchParams.get('versionId');

  try {
    const project = getAuthorizedSseProject(auth.ctx.user, id);

    if (action === 'zip') {
      if (!hasPermission(auth.ctx.user, 'export_reports') && !hasPermission(auth.ctx.user, 'access_evidence')) {
        return NextResponse.json({ error: 'Missing export/download permission.' }, { status: 403 });
      }
      const targetVerId = versionId || project.active_version_id || project.original_version_id;
      if (!targetVerId) {
        return NextResponse.json({ error: 'No snapshot version available to export.' }, { status: 404 });
      }
      const files = getVersionFiles(targetVerId);
      const zip = new JSZip();
      for (const f of files) {
        zip.file(f.path, f.content);
      }
      const outBuf = await zip.generateAsync({ type: 'nodebuffer' });
      const safeName = project.name.toLowerCase().replace(/[^a-z0-9._-]+/g, '-').slice(0, 60) || 'project';
      return new NextResponse(new Uint8Array(outBuf), {
        status: 200,
        headers: {
          'Content-Type': 'application/zip',
          'Content-Disposition': `attachment; filename="${safeName}-${targetVerId}.zip"`,
        },
      });
    }

    const bundle = getSseWorkspaceOverview(auth.ctx.user, project.id);
    if (versionId) {
      return NextResponse.json({
        ...bundle,
        requestedVersionFiles: getVersionFiles(versionId),
      });
    }
    return NextResponse.json(bundle);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Unable to load project.';
    return NextResponse.json(
      { error: msg.replace(/^(FORBIDDEN|NOT_FOUND):/, '').trim() },
      { status: mapErrorStatus(msg) }
    );
  }
}

export async function DELETE(
  req: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const { id } = await context.params;

  try {
    const project = getAuthorizedSseProject(auth.ctx.user, id);
    if (!hasPermission(auth.ctx.user, 'manage_assets') && project.created_by !== auth.ctx.user.email) {
      return NextResponse.json({ error: 'Only project creator or asset admin may delete this project.' }, { status: 403 });
    }

    const db = getDb();
    db.prepare('DELETE FROM sse_projects WHERE id = ?').run(project.id);

    writeAuditLog({
      userId: auth.ctx.user.id,
      userEmail: auth.ctx.user.email,
      organizationId: project.organization_id,
      departmentId: project.department_id,
      action: 'SSE_PROJECT_DELETED',
      resourceType: 'sse_project',
      resourceId: project.id,
      details: { name: project.name },
    });

    return NextResponse.json({ deleted: true, projectId: project.id });
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Unable to delete project.';
    return NextResponse.json(
      { error: msg.replace(/^(FORBIDDEN|NOT_FOUND):/, '').trim() },
      { status: mapErrorStatus(msg) }
    );
  }
}
