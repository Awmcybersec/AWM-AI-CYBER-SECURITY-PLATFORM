import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { downloadKaliRootfsLayers } from '../scripts/download-kali-rootfs.mjs';

function createRegistryFetch({
  targetArch = 'amd64',
  configArch = targetArch,
  layerBytes = Buffer.from('safe-rootfs-layer'),
  layerDigest,
} = {}) {
  const actualLayerDigest = `sha256:${createHash('sha256').update(layerBytes).digest('hex')}`;
  const digest = layerDigest || actualLayerDigest;
  const configBytes = Buffer.from(JSON.stringify({ os: 'linux', architecture: configArch }));
  const configDigest = `sha256:${createHash('sha256').update(configBytes).digest('hex')}`;
  const platformManifest = Buffer.from(
    JSON.stringify({ config: { digest: configDigest }, layers: [{ digest }] })
  );
  const manifestDigest = `sha256:${createHash('sha256').update(platformManifest).digest('hex')}`;
  const requests = [];
  const fetcher = async (url) => {
    requests.push(url);
    if (url.startsWith('https://auth.docker.io/')) {
      return Response.json({ token: 'test-token' });
    }
    if (url.endsWith('/manifests/latest')) {
      return Response.json({
        manifests: [
          {
            digest: manifestDigest,
            platform: { os: 'linux', architecture: targetArch },
          },
        ],
      });
    }
    if (url.endsWith(`/manifests/${manifestDigest}`)) {
      return new Response(platformManifest);
    }
    if (url.endsWith(`/blobs/${configDigest}`)) {
      return new Response(configBytes);
    }
    if (url.endsWith(`/blobs/${digest}`)) {
      return new Response(layerBytes);
    }
    throw new Error(`Unexpected registry request: ${url}`);
  };
  return { configBytes, configDigest, digest, fetcher, manifestDigest, requests };
}

async function withOutputDirectory(run) {
  const outDir = await mkdtemp(path.join(os.tmpdir(), 'awm-kali-bootstrap-'));
  try {
    await run(outDir);
  } finally {
    await rm(outDir, { recursive: true, force: true });
  }
}

test('downloads and verifies OCI layers before extraction', async () => {
  await withOutputDirectory(async (outDir) => {
    const layerBytes = Buffer.from('verified-rootfs-layer');
    const { fetcher } = createRegistryFetch({ layerBytes });

    await downloadKaliRootfsLayers(outDir, 'amd64', fetcher);

    assert.deepEqual(await readFile(path.join(outDir, 'layer-0.tar.gz')), layerBytes);
  });
});

test('rejects a layer whose bytes do not match its registry digest', async () => {
  await withOutputDirectory(async (outDir) => {
    const expectedBytes = Buffer.from('expected-layer');
    const actualBytes = Buffer.from('tampered-layer');
    const expectedDigest = `sha256:${createHash('sha256').update(expectedBytes).digest('hex')}`;
    const { fetcher } = createRegistryFetch({ layerBytes: actualBytes, layerDigest: expectedDigest });

    await assert.rejects(
      downloadKaliRootfsLayers(outDir, 'amd64', fetcher),
      /failed SHA-256 verification/
    );
    assert.deepEqual(await readdir(outDir), []);
  });
});

test('rejects an OCI image index without a matching Linux architecture', async () => {
  await withOutputDirectory(async (outDir) => {
    const { fetcher } = createRegistryFetch({ targetArch: 'amd64' });

    await assert.rejects(
      downloadKaliRootfsLayers(outDir, 'arm64', fetcher),
      /No Linux image manifest found for architecture arm64/
    );
  });
});

test('rejects a platform manifest that does not match its registry descriptor digest', async () => {
  await withOutputDirectory(async (outDir) => {
    const { fetcher, manifestDigest } = createRegistryFetch();
    const tamperedFetcher = async (url, options) => {
      if (url.endsWith(`/manifests/${manifestDigest}`)) {
        return Response.json({ config: { digest: `sha256:${'c'.repeat(64)}` }, layers: [] });
      }
      return fetcher(url, options);
    };

    await assert.rejects(
      downloadKaliRootfsLayers(outDir, 'amd64', tamperedFetcher),
      /image manifest .* failed SHA-256 verification/
    );
    assert.deepEqual(await readdir(outDir), []);
  });
});

test('rejects a manifest whose image config platform does not match the requested architecture', async () => {
  await withOutputDirectory(async (outDir) => {
    const { fetcher } = createRegistryFetch({ targetArch: 'amd64', configArch: 'arm64' });
    await assert.rejects(
      downloadKaliRootfsLayers(outDir, 'amd64', fetcher),
      /OCI image config platform mismatch/
    );
    assert.deepEqual(await readdir(outDir), []);
  });
});
