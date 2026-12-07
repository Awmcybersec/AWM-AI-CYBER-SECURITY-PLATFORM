import { NextRequest, NextResponse } from 'next/server';
import { requireAuth } from '@/lib/auth';
import { runMobileApkAnalysis } from '@/lib/engines/mobile';
import { toSafePublicError } from '@/lib/security/errors';
import { checkEngineResourceAccess, getEngineErrorStatus, getTenantScope } from '@/lib/tenant/rbac';
import { getContentLengthError } from '@/lib/security/request-limits';

export async function POST(req: NextRequest) {
  const auth = requireAuth(req, 'analyst');
  if (auth.errorResponse) return auth.errorResponse;

  const scope = getTenantScope(auth.ctx.user);
  const lengthError = getContentLengthError(req, 40 * 1024 * 1024, 'Mobile APK');
  if (lengthError) return NextResponse.json({ error: lengthError }, { status: 413 });

  try {
    const contentType = req.headers.get('content-type') || '';
    if (contentType.includes('multipart/form-data')) {
      const formData = await req.formData();
      const file = formData.get('apk');
      const manifestText = formData.get('manifestXmlText');
      const nscText = formData.get('networkSecurityXmlText');
      const appLabel = formData.get('appLabel');
      const assetIdRaw = formData.get('assetId');
      const assetId = typeof assetIdRaw === 'string' && assetIdRaw.trim() ? assetIdRaw.trim() : null;

      const access = checkEngineResourceAccess(auth.ctx.user, { assetId });
      if (!access.allowed) {
        return NextResponse.json({ error: access.reason }, { status: 403 });
      }

      let apkBuffer: Buffer | undefined;
      if (file && file instanceof File) {
        const ab = await file.arrayBuffer();
        if (ab.byteLength > 25 * 1024 * 1024) {
          return NextResponse.json({ error: 'APK upload limit is 25MB in this runtime.' }, { status: 413 });
        }
        apkBuffer = Buffer.from(ab);
      }

      const result = await runMobileApkAnalysis({
        apkBuffer,
        manifestXmlText: typeof manifestText === 'string' ? manifestText : undefined,
        networkSecurityXmlText: typeof nscText === 'string' ? nscText : undefined,
        appLabel: typeof appLabel === 'string' ? appLabel : file instanceof File ? file.name : undefined,
        assetId,
        organizationId: scope.organizationId,
        departmentId: scope.departmentId,
        startedBy: auth.ctx.user.email,
      });
      return NextResponse.json(result, {
        headers: { 'Cache-Control': 'no-store, private', 'X-Content-Type-Options': 'nosniff' },
      });
    }

    const body = await req.json().catch(() => null);
    const access = checkEngineResourceAccess(auth.ctx.user, {
      assetId: body?.assetId ? String(body.assetId) : null,
      engagementId: body?.engagementId ? String(body.engagementId) : null,
    });
    if (!access.allowed) {
      return NextResponse.json({ error: access.reason }, { status: 403 });
    }

    let apkBuffer: Buffer | undefined;
    if (body?.apkBase64) {
      if (String(body.apkBase64).length > 35 * 1024 * 1024) {
        return NextResponse.json({ error: 'APK upload limit is 25MB in this runtime.' }, { status: 413 });
      }
      apkBuffer = Buffer.from(String(body.apkBase64), 'base64');
    }

    const result = await runMobileApkAnalysis({
      apkBuffer,
      manifestXmlText: body?.manifestXmlText,
      networkSecurityXmlText: body?.networkSecurityXmlText,
      appLabel: body?.appLabel,
      assetId: body?.assetId,
      organizationId: scope.organizationId,
      departmentId: scope.departmentId,
      startedBy: auth.ctx.user.email,
    });
    return NextResponse.json(result, {
      headers: { 'Cache-Control': 'no-store, private', 'X-Content-Type-Options': 'nosniff' },
    });
  } catch (err) {
    return NextResponse.json(
      { error: toSafePublicError(err, 'Mobile APK analysis failed', 'mobile_engine_error') },
      { status: getEngineErrorStatus(err) }
    );
  }
}
