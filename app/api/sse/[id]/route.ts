import { NextRequest, NextResponse } from 'next/server';
import JSZip from 'jszip';
import { requireAuth } from '@/lib/auth';
import { getDb } from '@/lib/db';
import { writeAuditLog } from '@/lib/platform/jobs';
import { redactSensitiveText } from '@/lib/security/redaction';
import { hasPermission } from '@/lib/tenant/rbac';
import {
  getAuthorizedSseProject,
  getSseWorkspaceOverview,
  getVersionFiles,
} from '@/lib/sse/service';

const noStoreHeaders = { 'Cache-Control': 'no-store, private', 'X-Content-Type-Options': 'nosniff' };

function mapErrorStatus(msg: string): number {
  if (msg.startsWith('FORBIDDEN:')) return 403;
  if (msg.startsWith('NOT_FOUND:')) return 404;
  return 400;
}

function getProjectVersionId(projectId: string, organizationId: string, versionId: string): string | null {
  const row = getDb()
    .prepare(
      'SELECT id FROM sse_project_versions WHERE id = ? AND project_id = ? AND organization_id = ?'
    )
    .get(versionId, projectId, organizationId) as { id: string } | undefined;
  return row?.id ?? null;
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
        return NextResponse.json({ error: 'Missing export/download permission.' }, { status: 403, headers: noStoreHeaders });
      }
      const targetVerId = versionId || project.active_version_id || project.original_version_id;
      if (!targetVerId) {
        return NextResponse.json({ error: 'No snapshot version available to export.' }, { status: 404, headers: noStoreHeaders });
      }
      const authorizedVersionId = getProjectVersionId(project.id, project.organization_id, targetVerId);
      if (!authorizedVersionId) {
        return NextResponse.json({ error: 'Project version snapshot not found.' }, { status: 404, headers: noStoreHeaders });
      }
      const files = getVersionFiles(authorizedVersionId);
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
          ...noStoreHeaders,
        },
      });
    }

    const bundle = getSseWorkspaceOverview(auth.ctx.user, project.id);
    if (versionId) {
      const authorizedVersionId = getProjectVersionId(project.id, project.organization_id, versionId);
      if (!authorizedVersionId) {
        return NextResponse.json(
          { error: 'Project version snapshot not found.' },
          { status: 404, headers: noStoreHeaders }
        );
      }
      return NextResponse.json({
        ...bundle,
        requestedVersionFiles: getVersionFiles(authorizedVersionId),
      }, { headers: noStoreHeaders });
    }
    return NextResponse.json(bundle, { headers: noStoreHeaders });
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Unable to load project.';
    return NextResponse.json(
      { error: redactSensitiveText(msg.replace(/^(FORBIDDEN|NOT_FOUND):/, '').trim(), { includePersonalData: true }) },
      { status: mapErrorStatus(msg), headers: noStoreHeaders }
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

    return NextResponse.json({ deleted: true, projectId: project.id }, { headers: noStoreHeaders });
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Unable to delete project.';
    return NextResponse.json(
      { error: redactSensitiveText(msg.replace(/^(FORBIDDEN|NOT_FOUND):/, '').trim(), { includePersonalData: true }) },
      { status: mapErrorStatus(msg), headers: noStoreHeaders }
    );
  }
}
