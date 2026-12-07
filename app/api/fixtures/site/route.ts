import { NextResponse } from 'next/server';

export async function GET() {
  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>AWM Controlled Lab Target</title>
</head>
<body>
  <h1>AWM Controlled Security Lab Target</h1>
  <nav>
    <a href="/api/fixtures/site/search?q=audit&id=1">Search Catalog</a>
    <a href="/api/fixtures/site/admin">Admin Console</a>
    <a href="/api/fixtures/site/backup">Backup Archive</a>
    <a href="/api/fixtures/site/robots.txt">Robots</a>
    <a href="/api/fixtures/api/openapi.json">OpenAPI Spec</a>
  </nav>
  <form method="GET" action="/api/fixtures/site/search">
    <input type="text" name="q" value="" />
    <input type="text" name="id" value="1" />
    <button type="submit">Search</button>
  </form>
  <script>
    async function loadLabUsers() {
      const res = await fetch('/api/fixtures/api/users');
      return res.json();
    }
  </script>
</body>
</html>`;

  return new NextResponse(html, {
    status: 200,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Set-Cookie': 'awm_lab_session=lab_sess_987654; Path=/',
      'X-Powered-By': 'AWM-Lab-Express/4.18.2',
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Credentials': 'true',
    },
  });
}
