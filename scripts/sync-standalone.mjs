import fs from 'node:fs';
import path from 'node:path';

const root = process.cwd();
const nextDir = path.join(root, '.next');
const standaloneDir = path.join(nextDir, 'standalone');
const srcStatic = path.join(nextDir, 'static');
const srcPublic = path.join(root, 'public');

if (!fs.existsSync(nextDir) || !fs.existsSync(srcStatic)) {
  console.error('[sync-standalone] Missing .next/static build output.');
  process.exit(1);
}

if (fs.existsSync(standaloneDir)) {
  const destStatic = path.join(standaloneDir, '.next', 'static');
  fs.rmSync(destStatic, { recursive: true, force: true });
  fs.mkdirSync(path.dirname(destStatic), { recursive: true });
  fs.cpSync(srcStatic, destStatic, { recursive: true });

  if (fs.existsSync(srcPublic)) {
    const destPublic = path.join(standaloneDir, 'public');
    fs.rmSync(destPublic, { recursive: true, force: true });
    fs.cpSync(srcPublic, destPublic, { recursive: true });
  }

  const chunkCount = fs.existsSync(path.join(destStatic, 'chunks'))
    ? fs.readdirSync(path.join(destStatic, 'chunks')).length
    : 0;
  console.log(`[sync-standalone] Synced .next/static (${chunkCount} chunk entries) and public/ into .next/standalone.`);
} else {
  console.log('[sync-standalone] No .next/standalone directory found; skipping standalone asset sync.');
}
