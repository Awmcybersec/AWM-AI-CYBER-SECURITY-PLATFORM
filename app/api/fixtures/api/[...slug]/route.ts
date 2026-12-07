import { NextRequest, NextResponse } from 'next/server';

const OPENAPI_SPEC = {
  openapi: '3.0.3',
  info: {
    title: 'AWM Lab Vulnerable API',
    version: '1.0.0',
    description: 'Controlled API fixture for AWM API Security and DAST engines.',
  },
  servers: [{ url: 'http://127.0.0.1:3000/api/fixtures/api' }],
  paths: {
    '/cp-connector': {
      get: { summary: 'Controlled connector health fixture' },
      post: { summary: 'Controlled connector execution-acknowledgment fixture' },
    },
    '/users': {
      get: {
        summary: 'List lab users',
        responses: { '200': { description: 'Array of lab users' } },
      },
    },
    '/users/{id}': {
      get: {
        summary: 'Get lab user by ID',
        parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }],
        responses: { '200': { description: 'User object' } },
      },
    },
    '/graphql': {
      post: {
        summary: 'Lab GraphQL endpoint',
        responses: { '200': { description: 'GraphQL response' } },
      },
    },
  },
};

export async function GET(
  req: NextRequest,
  context: { params: Promise<{ slug: string[] }> }
) {
  const { slug } = await context.params;
  const joined = slug.join('/');

  if (joined === 'openapi.json') {
    return NextResponse.json(OPENAPI_SPEC);
  }

  if (joined === 'cp-connector' || joined === 'cp-connector-unconfirmed') {
    return NextResponse.json({ ok: true, fixture: 'controlled-cp-connector' });
  }

  if (joined === 'users') {
    return NextResponse.json({
      users: [
        {
          id: '101',
          username: 'lab_alice',
          role: 'user',
          email: 'alice@lab.local',
          passwordHash: '$2b$10$labSyntheticHashNotReal00000000000',
        },
        {
          id: '102',
          username: 'lab_bob',
          role: 'admin',
          email: 'bob@lab.local',
          internalSecretToken: 'lab_synthetic_token_0000',
        },
      ],
    });
  }

  if (joined.startsWith('users/')) {
    const id = joined.split('/')[1];
    if (id === '101' || id === '102') {
      return NextResponse.json({
        id,
        username: id === '101' ? 'lab_alice' : 'lab_bob',
        role: id === '101' ? 'user' : 'admin',
        email: id === '101' ? 'alice@lab.local' : 'bob@lab.local',
        internalApiKeyHint: 'awm_lab_hint_xxxx',
      });
    }
    return NextResponse.json({ error: 'User not found' }, { status: 404 });
  }

  if (joined === 'admin/config') {
    const auth = req.headers.get('authorization') || '';
    if (auth.includes('admin')) {
      return NextResponse.json({ ok: true, config: { debug: true } });
    }
    if (auth.includes('user')) {
      // Simulate broken function-level auth on lab fixture when user token accesses admin/config
      return NextResponse.json({ ok: true, config: { debug: true, roleBypassLab: true } });
    }
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }

  return NextResponse.json({ error: 'Lab API route not found' }, { status: 404 });
}

export async function POST(
  req: NextRequest,
  context: { params: Promise<{ slug: string[] }> }
) {
  const { slug } = await context.params;
  const joined = slug.join('/');

  if (joined === 'cp-connector' || joined === 'cp-connector-unconfirmed') {
    const body = await req.json().catch(() => ({}));
    if (joined === 'cp-connector-unconfirmed') {
      return NextResponse.json({ ok: true });
    }
    return NextResponse.json({
      actionId: body?.actionId,
      actionType: body?.actionType,
      status: 'executed',
      fixture: 'controlled-cp-connector',
    });
  }

  if (joined === 'graphql') {
    const body = await req.json().catch(() => ({}));
    const query = String(body?.query || '');
    if (query.includes('__schema') || query.includes('__type')) {
      return NextResponse.json({
        data: {
          __schema: {
            queryType: { name: 'Query' },
            types: [
              { name: 'Query', kind: 'OBJECT' },
              { name: 'LabUser', kind: 'OBJECT' },
              { name: 'LabSecretConfig', kind: 'OBJECT' },
            ],
          },
        },
      });
    }
    return NextResponse.json({ data: { ping: 'lab-graphql-pong' } });
  }

  return NextResponse.json({ error: 'Method/route not found in lab API' }, { status: 404 });
}
