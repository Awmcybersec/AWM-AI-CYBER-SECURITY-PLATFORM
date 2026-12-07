import { NextRequest, NextResponse } from 'next/server';

export async function GET(
  _req: NextRequest,
  context: { params: Promise<{ path: string }> }
) {
  const { path } = await context.params;
  if (path === 'admin') {
    return NextResponse.json(
      { area: 'lab-admin', message: 'Restricted administrative endpoint (403 lab response)' },
      { status: 403 }
    );
  }
  if (path === 'backup') {
    return NextResponse.json(
      {
        area: 'lab-backup',
        files: ['schema-lab.sql.bak', 'config-lab.yml.old'],
        note: 'Controlled directory discovery fixture',
      },
      { status: 200 }
    );
  }
  if (path === 'robots.txt') {
    return new NextResponse('User-agent: *\nDisallow: /api/fixtures/site/admin\nDisallow: /api/fixtures/site/backup\n', {
      status: 200,
      headers: { 'Content-Type': 'text/plain; charset=utf-8' },
    });
  }
  if (path === 'health') {
    return NextResponse.json({ status: 'lab-healthy', service: 'awm-controlled-target' });
  }
  return NextResponse.json({ error: 'Not found in lab fixture' }, { status: 404 });
}
