import { createHash } from 'node:crypto';
import { createWriteStream, rmSync, statSync } from 'node:fs';
import path from 'node:path';
import { Readable, Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { pathToFileURL } from 'node:url';

const REGISTRY = 'https://registry-1.docker.io/v2/kalilinux/kali-rolling';
const SHA256_DIGEST = /^sha256:([a-f0-9]{64})$/i;

async function fetchJson(fetcher, url, headers = {}, expectedDigest) {
  const response = await fetcher(url, { headers });
  if (!response.ok) throw new Error(`HTTP ${response.status} for ${url}`);
  const body = Buffer.from(await response.arrayBuffer());
  if (expectedDigest) {
    const digestMatch = SHA256_DIGEST.exec(expectedDigest);
    if (!digestMatch) throw new Error(`Invalid OCI manifest digest: ${expectedDigest}`);
    const actualDigest = createHash('sha256').update(body).digest('hex');
    if (actualDigest !== digestMatch[1].toLowerCase()) {
      throw new Error(`OCI image manifest ${expectedDigest} failed SHA-256 verification`);
    }
  }
  try {
    return JSON.parse(body.toString('utf8'));
  } catch {
    throw new Error(`Invalid JSON response from ${url}`);
  }
}

export async function downloadKaliRootfsLayers(outDir, targetArch, fetcher = fetch) {
  const tokenResponse = await fetchJson(
    fetcher,
    'https://auth.docker.io/token?service=registry.docker.io&scope=repository:kalilinux/kali-rolling:pull'
  );
  if (!tokenResponse.token) throw new Error('Docker registry did not return a pull token');

  const headers = {
    Authorization: `Bearer ${tokenResponse.token}`,
    Accept:
      'application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.manifest.v1+json',
  };
  let manifest = await fetchJson(fetcher, `${REGISTRY}/manifests/latest`, headers);
  if (Array.isArray(manifest.manifests)) {
    const architectureManifest = manifest.manifests.find(
      (item) => item.platform?.os === 'linux' && item.platform.architecture === targetArch
    );
    if (!architectureManifest) {
      throw new Error(`No Linux image manifest found for architecture ${targetArch}`);
    }
    if (!SHA256_DIGEST.test(architectureManifest.digest || '')) {
      throw new Error(`Invalid OCI image manifest digest: ${architectureManifest.digest || '(missing)'}`);
    }
    manifest = await fetchJson(
      fetcher,
      `${REGISTRY}/manifests/${architectureManifest.digest}`,
      {
        Authorization: `Bearer ${tokenResponse.token}`,
        Accept: 'application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json',
      },
      architectureManifest.digest
    );
  }

  if (!Array.isArray(manifest.layers) || manifest.layers.length === 0) {
    throw new Error('Kali OCI image manifest contains no filesystem layers');
  }
  const configDigest = SHA256_DIGEST.exec(manifest.config?.digest || '');
  if (!configDigest) {
    throw new Error(`Unsupported or invalid OCI image config digest: ${manifest.config?.digest || '(missing)'}`);
  }
  const configResponse = await fetcher(`${REGISTRY}/blobs/${manifest.config.digest}`, {
    headers: { Authorization: `Bearer ${tokenResponse.token}` },
  });
  if (!configResponse.ok || !configResponse.body) {
    throw new Error(`Image config download failed: HTTP ${configResponse.status}`);
  }
  const configBytes = Buffer.from(await configResponse.arrayBuffer());
  const actualConfigDigest = createHash('sha256').update(configBytes).digest('hex');
  if (actualConfigDigest !== configDigest[1].toLowerCase()) {
    throw new Error(`OCI image config ${manifest.config.digest} failed SHA-256 verification`);
  }
  let imageConfig;
  try {
    imageConfig = JSON.parse(configBytes.toString('utf8'));
  } catch {
    throw new Error('OCI image config is not valid JSON');
  }
  if (imageConfig.os !== 'linux' || imageConfig.architecture !== targetArch) {
    throw new Error(
      `OCI image config platform mismatch: expected linux/${targetArch}, received ${imageConfig.os || 'unknown'}/${imageConfig.architecture || 'unknown'}`
    );
  }

  for (const [index, layer] of manifest.layers.entries()) {
    const digestMatch = SHA256_DIGEST.exec(layer.digest || '');
    if (!digestMatch) {
      throw new Error(`Unsupported or invalid OCI layer digest: ${layer.digest || '(missing)'}`);
    }

    const layerFile = path.join(outDir, `layer-${index}.tar.gz`);
    const response = await fetcher(`${REGISTRY}/blobs/${layer.digest}`, {
      headers: { Authorization: `Bearer ${tokenResponse.token}` },
    });
    if (!response.ok || !response.body) {
      throw new Error(`Layer download failed: HTTP ${response.status}`);
    }

    const hash = createHash('sha256');
    const verifyDigest = new Transform({
      transform(chunk, _encoding, callback) {
        hash.update(chunk);
        callback(null, chunk);
      },
    });
    try {
      await pipeline(
        Readable.fromWeb(response.body),
        verifyDigest,
        createWriteStream(layerFile, { flags: 'wx' })
      );
    } catch (error) {
      rmSync(layerFile, { force: true });
      throw error;
    }

    const actualDigest = hash.digest('hex');
    if (actualDigest !== digestMatch[1].toLowerCase()) {
      rmSync(layerFile, { force: true });
      throw new Error(
        `OCI layer ${layer.digest} failed SHA-256 verification (received sha256:${actualDigest})`
      );
    }
    console.log(`Verified ${layer.digest} and downloaded ${layerFile} (${statSync(layerFile).size} bytes)`);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [outDir, targetArch] = process.argv.slice(2);
  if (!outDir || !targetArch) {
    console.error('Usage: node download-kali-rootfs.mjs <output-directory> <architecture>');
    process.exitCode = 2;
  } else {
    downloadKaliRootfsLayers(outDir, targetArch).catch((error) => {
      console.error(error);
      process.exitCode = 1;
    });
  }
}
