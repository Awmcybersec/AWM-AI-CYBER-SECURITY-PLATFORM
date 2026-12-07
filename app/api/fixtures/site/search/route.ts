import { NextRequest, NextResponse } from 'next/server';

export async function GET(req: NextRequest) {
  const { searchParams } = new URL(req.url);
  const q = searchParams.get('q') ?? '';
  const id = searchParams.get('id') ?? '1';
  const file = searchParams.get('file') ?? '';

  // Controlled path traversal lab indicator (purely synthetic, never touches disk)
  if (file.includes('../') || file.includes('etc/passwd')) {
    return NextResponse.json(
      {
        status: 'indicator_triggered',
        simulated_file_header: 'root:x:0:0:root:/root:/bin/bash',
        note: 'Controlled AWM lab fixture simulation for path traversal detection.',
      },
      { status: 200 }
    );
  }

  // Controlled SQLi error-based lab indicator (purely synthetic, zero DB execution)
  if (id.includes("'") || id.includes('"') || q.includes("'")) {
    return new NextResponse(
      `Database Error: You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '${id.slice(0, 24)}' at line 1`,
      {
        status: 500,
        headers: { 'Content-Type': 'text/plain; charset=utf-8' },
      }
    );
  }

  // Controlled boolean-based differential lab indicator
  if (/1\s*=\s*2|false/i.test(id)) {
    return NextResponse.json({
      query: q,
      id,
      results: [],
      count: 0,
    });
  }

  if (/1\s*=\s*1|true/i.test(id)) {
    return NextResponse.json({
      query: q,
      id,
      results: [
        { id: 1, title: 'Enterprise Firewall Policy', department: 'SecOps' },
        { id: 2, title: 'TLS Rotation Schedule', department: 'Infrastructure' },
      ],
      count: 2,
    });
  }

  // Controlled time-based differential indicator (bounded safely to 450ms)
  if (/sleep\(|pg_sleep|waitfor/i.test(id)) {
    await new Promise((resolve) => setTimeout(resolve, 450));
    return NextResponse.json({ query: q, id, delayed: true, count: 1 });
  }

  // Controlled reflected test probe indicator
  if (q) {
    return new NextResponse(
      `<!doctype html><html><body><h2>Lab Search Results</h2><p>Query: ${q}</p></body></html>`,
      {
        status: 200,
        headers: { 'Content-Type': 'text/html; charset=utf-8' },
      }
    );
  }

  return NextResponse.json({
    query: q,
    id,
    results: [{ id: 1, title: 'Baseline Lab Record', department: 'SecOps' }],
    count: 1,
  });
}
