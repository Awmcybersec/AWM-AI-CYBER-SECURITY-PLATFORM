import { NextRequest, NextResponse } from 'next/server';
import { getAuthContext } from '@/lib/auth';
import { getDb } from '@/lib/db';

export async function POST(req: NextRequest) {
  const ctx = getAuthContext(req);
  if (ctx) {
    const db = getDb();
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(ctx.tokenHash);
  }
  return NextResponse.json({ ok: true });
}
