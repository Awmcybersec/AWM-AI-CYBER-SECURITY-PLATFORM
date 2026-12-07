import crypto from 'node:crypto';
import JSZip from 'jszip';
import { validateResolvedAddressSafety, validateUrlSafety } from '@/lib/security/scope';
import type { SseSourceFileEntry } from '@/lib/types';

export const SSE_INGESTION_LIMITS = {
  maxFiles: 400,
  maxZipBytes: 15 * 1024 * 1024,
  maxUncompressedBytes: 20 * 1024 * 1024,
  maxSingleFileBytes: 1.5 * 1024 * 1024,
};

const IGNORED_PATH_SEGMENTS = [
  'node_modules/',
  '.git/',
  '.next/',
  'dist/',
  'build/',
  'coverage/',
  '__pycache__/',
  '.venv/',
  'venv/',
  '.idea/',
  '.vscode/',
];

const TEXT_EXTENSIONS = new Set([
  'ts',
  'tsx',
  'js',
  'jsx',
  'mjs',
  'cjs',
  'py',
  'java',
  'kt',
  'kts',
  'php',
  'go',
  'rs',
  'rb',
  'cs',
  'vb',
  'c',
  'cc',
  'cpp',
  'h',
  'hpp',
  'swift',
  'sql',
  'html',
  'htm',
  'css',
  'scss',
  'sass',
  'less',
  'json',
  'yaml',
  'yml',
  'toml',
  'xml',
  'ini',
  'conf',
  'env',
  'tf',
  'tfvars',
  'hcl',
  'sh',
  'bash',
  'zsh',
  'ps1',
  'md',
  'txt',
  'gradle',
  'properties',
  'lock',
  'prisma',
]);

const BINARY_EXTENSIONS = new Set([
  'png',
  'jpg',
  'jpeg',
  'gif',
  'webp',
  'ico',
  'bmp',
  'svgz',
  'woff',
  'woff2',
  'ttf',
  'eot',
  'otf',
  'pdf',
  'zip',
  'tar',
  'gz',
  '7z',
  'exe',
  'dll',
  'so',
  'dylib',
  'jar',
  'war',
  'class',
  'pyc',
  'o',
  'a',
  'mp4',
  'mp3',
  'wav',
  'mov',
]);

export function detectFileLanguage(filePath: string): string {
  const normalized = filePath.replace(/\\/g, '/');
  const base = normalized.split('/').pop()?.toLowerCase() || '';
  if (base === 'dockerfile' || base.startsWith('dockerfile.')) return 'dockerfile';
  if (base === 'makefile') return 'makefile';
  if (base.startsWith('.env')) return 'env';
  if (base === 'requirements.txt' || base === 'pipfile') return 'python_manifest';
  if (base === 'package.json' || base === 'package-lock.json') return 'json';

  const ext = base.includes('.') ? base.split('.').pop()?.toLowerCase() || '' : '';
  if (['ts', 'tsx'].includes(ext)) return 'typescript';
  if (['js', 'jsx', 'mjs', 'cjs'].includes(ext)) return 'javascript';
  if (ext === 'py') return 'python';
  if (ext === 'java') return 'java';
  if (ext === 'php') return 'php';
  if (ext === 'go') return 'go';
  if (ext === 'rs') return 'rust';
  if (ext === 'rb') return 'ruby';
  if (ext === 'cs') return 'csharp';
  if (ext === 'kt' || ext === 'kts') return 'kotlin';
  if (ext === 'swift') return 'swift';
  if (['c', 'cpp', 'cc', 'h', 'hpp'].includes(ext)) return 'c_cpp';
  if (ext === 'sql' || ext === 'prisma') return 'sql';
  if (ext === 'yml' || ext === 'yaml') return 'yaml';
  if (ext === 'tf' || ext === 'tfvars' || ext === 'hcl') return 'terraform';
  if (ext === 'json') return 'json';
  if (ext === 'xml') return 'xml';
  if (ext === 'html' || ext === 'htm') return 'html';
  if (ext === 'css' || ext === 'scss') return 'css';
  if (ext === 'sh' || ext === 'bash') return 'shell';
  return ext || 'text';
}

export function validateSafeArchivePath(rawPath: string): string {
  const cleaned = rawPath.replace(/\\/g, '/').trim();
  if (!cleaned) throw new Error('Empty path in uploaded project.');
  if (
    cleaned.startsWith('/') ||
    cleaned.startsWith('\\') ||
    cleaned.includes('\0') ||
    /^[A-Za-z]:/.test(cleaned) ||
    /(^|\/)\.\.(\/|$)/.test(cleaned)
  ) {
    throw new Error(`Unsafe path traversal / ZIP Slip entry rejected: "${rawPath.slice(0, 120)}"`);
  }
  const normalized = cleaned.replace(/^(\.\/)+/, '').replace(/\/+/g, '/');
  if (!normalized || normalized === '.' || normalized === '..') {
    throw new Error(`Invalid normalized file path: "${rawPath.slice(0, 120)}"`);
  }
  return normalized;
}

function shouldSkipNonSourceFile(normalizedPath: string): boolean {
  const lower = normalizedPath.toLowerCase();
  if (IGNORED_PATH_SEGMENTS.some((seg) => lower.includes(seg))) return true;
  const base = lower.split('/').pop() || '';
  if (!base || base === '.ds_store' || base === 'thumbs.db') return true;
  const ext = base.includes('.') ? base.split('.').pop() || '' : '';
  if (BINARY_EXTENSIONS.has(ext)) return true;
  if (
    ext &&
    !TEXT_EXTENSIONS.has(ext) &&
    base !== 'dockerfile' &&
    !base.startsWith('dockerfile.') &&
    !base.startsWith('.env') &&
    base !== 'makefile' &&
    base !== 'gemfile' &&
    base !== 'podfile' &&
    base !== 'cargo.toml'
  ) {
    return false;
  }
  return false;
}

export function computeTreeSha256(files: SseSourceFileEntry[]): string {
  const sorted = [...files].sort((a, b) => a.path.localeCompare(b.path));
  const payload = sorted.map((f) => `${f.path}:${f.sha256}`).join('\n');
  return crypto.createHash('sha256').update(payload).digest('hex');
}

function stripCommonTopDir(entries: Array<{ path: string; content: string; size: number }>): typeof entries {
  if (entries.length < 2) return entries;
  const firstSegments = new Set(entries.map((e) => (e.path.includes('/') ? e.path.split('/')[0] : '')));
  if (firstSegments.size === 1) {
    const prefix = Array.from(firstSegments)[0];
    if (prefix) {
      return entries.map((e) => ({
        ...e,
        path: e.path.slice(prefix.length + 1),
      }));
    }
  }
  return entries;
}

export function normalizeSourceFiles(
  inputs: Array<{ path: string; content: string }>
): { files: SseSourceFileEntry[]; totalBytes: number; treeHash: string; skippedFiles: string[] } {
  if (!Array.isArray(inputs) || inputs.length === 0) {
    throw new Error('At least one source file is required.');
  }
  if (inputs.length > SSE_INGESTION_LIMITS.maxFiles) {
    throw new Error(`Project file count (${inputs.length}) exceeds maximum safe limit (${SSE_INGESTION_LIMITS.maxFiles}).`);
  }

  let totalBytes = 0;
  const skippedFiles: string[] = [];
  const rawCollected: Array<{ path: string; content: string; size: number }> = [];
  const seenPaths = new Set<string>();

  for (const item of inputs) {
    const safePath = validateSafeArchivePath(item.path);
    if (shouldSkipNonSourceFile(safePath)) {
      skippedFiles.push(safePath);
      continue;
    }
    const content = typeof item.content === 'string' ? item.content : '';
    if (content.includes('\u0000')) {
      skippedFiles.push(`${safePath} (binary null bytes)`);
      continue;
    }
    const size = Buffer.byteLength(content, 'utf8');
    if (size > SSE_INGESTION_LIMITS.maxSingleFileBytes) {
      throw new Error(`File "${safePath}" (${size} bytes) exceeds 1.5MB single-file limit.`);
    }
    totalBytes += size;
    if (totalBytes > SSE_INGESTION_LIMITS.maxUncompressedBytes) {
      throw new Error('Total project source size exceeds 20MB limit.');
    }
    if (seenPaths.has(safePath)) continue;
    seenPaths.add(safePath);
    rawCollected.push({ path: safePath, content, size });
  }

  if (rawCollected.length === 0) {
    throw new Error('No analyzable text/source files remained after filtering binary/vendor paths.');
  }

  const normalized = stripCommonTopDir(rawCollected);
  const files: SseSourceFileEntry[] = normalized.map((f) => ({
    path: f.path,
    content: f.content,
    size: f.size,
    sha256: crypto.createHash('sha256').update(f.content, 'utf8').digest('hex'),
    language: detectFileLanguage(f.path),
  }));

  return {
    files,
    totalBytes,
    treeHash: computeTreeSha256(files),
    skippedFiles,
  };
}

export async function ingestZipBuffer(zipBuffer: Buffer): Promise<{
  files: SseSourceFileEntry[];
  totalBytes: number;
  treeHash: string;
  skippedFiles: string[];
}> {
  if (!zipBuffer || zipBuffer.byteLength === 0) {
    throw new Error('ZIP archive payload is empty.');
  }
  if (zipBuffer.byteLength > SSE_INGESTION_LIMITS.maxZipBytes) {
    throw new Error(`ZIP archive exceeds maximum ${SSE_INGESTION_LIMITS.maxZipBytes / (1024 * 1024)}MB size limit.`);
  }

  const zip = await JSZip.loadAsync(zipBuffer);
  const allEntries = Object.values(zip.files);
  if (allEntries.length > SSE_INGESTION_LIMITS.maxFiles * 4) {
    throw new Error(`Archive contains ${allEntries.length} entries, exceeding safe entry limit.`);
  }

  let cumulativeBytes = 0;
  const skippedFiles: string[] = [];
  const extracted: Array<{ path: string; content: string }> = [];

  for (const entry of allEntries) {
    // Reject symlinks in ZIP unixPermissions (0120000 = 0o120000 = 40960)
    const unixPerm = (entry as unknown as { unixPermissions?: number | null }).unixPermissions;
    if (typeof unixPerm === 'number' && (unixPerm & 0o170000) === 0o120000) {
      throw new Error(`Symlink archive entry strictly rejected for security: "${entry.name.slice(0, 120)}"`);
    }

    const safePath = validateSafeArchivePath(entry.name);
    if (entry.dir) continue;

    if (shouldSkipNonSourceFile(safePath)) {
      skippedFiles.push(safePath);
      continue;
    }

    const internalData = (entry as unknown as { _data?: { uncompressedSize?: number } })._data;
    if (internalData?.uncompressedSize && internalData.uncompressedSize > SSE_INGESTION_LIMITS.maxSingleFileBytes) {
      throw new Error(`Archive entry "${safePath}" declared uncompressed size exceeds single-file limit.`);
    }

    const buf = await new Promise<Buffer>((resolve, reject) => {
      const stream = entry.nodeStream('nodebuffer');
      const chunks: Buffer[] = [];
      let entryRead = 0;
      let aborted = false;

      const fail = (reason: string) => {
        if (aborted) return;
        aborted = true;
        try {
          (stream as unknown as { pause?: () => void }).pause?.();
        } catch {
          // ignore
        }
        reject(new Error(reason));
      };

      stream.on('data', (chunk: Buffer | Uint8Array) => {
        if (aborted) return;
        const b = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        entryRead += b.byteLength;
        cumulativeBytes += b.byteLength;
        if (entryRead > SSE_INGESTION_LIMITS.maxSingleFileBytes) {
          fail(`Archive entry "${safePath}" exceeded 1.5MB inflated size limit.`);
          return;
        }
        if (cumulativeBytes > SSE_INGESTION_LIMITS.maxUncompressedBytes) {
          fail('Potential archive bomb rejected: cumulative uncompressed size exceeds 20MB limit.');
          return;
        }
        chunks.push(b);
      });

      stream.on('end', () => {
        if (!aborted) resolve(Buffer.concat(chunks));
      });
      stream.on('error', (err) => {
        if (!aborted) reject(err);
      });
    });

    if (buf.includes(0)) {
      skippedFiles.push(`${safePath} (binary)`);
      continue;
    }

    extracted.push({
      path: safePath,
      content: buf.toString('utf8'),
    });

    if (extracted.length >= SSE_INGESTION_LIMITS.maxFiles) {
      skippedFiles.push('...remaining files omitted beyond 400-file workspace cap');
      break;
    }
  }

  const normalized = normalizeSourceFiles(extracted);
  return {
    ...normalized,
    skippedFiles: [...skippedFiles, ...normalized.skippedFiles],
  };
}

export async function validateAndFetchGitRepository(params: {
  repoUrl: string;
  branch?: string;
  ownerConfirmedAuth: boolean;
  files?: Array<{ path: string; content: string }>;
}): Promise<{
  validatedUrl: string;
  branch: string;
  files: SseSourceFileEntry[];
  totalBytes: number;
  treeHash: string;
  skippedFiles: string[];
  fetchMode: 'supplied_snapshot' | 'github_archive_pull';
}> {
  if (!params.ownerConfirmedAuth) {
    throw new Error('Explicit ownership / authorization confirmation is required before onboarding a repository.');
  }

  const urlCheck = validateUrlSafety(params.repoUrl);
  if (!urlCheck.valid || !urlCheck.parsed) {
    throw new Error(urlCheck.error || 'Invalid repository URL.');
  }
  if (urlCheck.parsed.protocol !== 'https:') {
    throw new Error('Only HTTPS repository URLs are permitted for safe repository onboarding.');
  }
  const ssrf = await validateResolvedAddressSafety(params.repoUrl, { allowLocalFixture: false });
  if (!ssrf.safe) {
    throw new Error(ssrf.error || 'Repository URL blocked by SSRF security policy.');
  }

  const branch = (params.branch || 'main').replace(/[^A-Za-z0-9._\-\/]/g, '') || 'main';

  if (params.files && params.files.length > 0) {
    const norm = normalizeSourceFiles(params.files);
    return {
      validatedUrl: urlCheck.parsed.toString(),
      branch,
      ...norm,
      fetchMode: 'supplied_snapshot',
    };
  }

  // Optional direct read-only GitHub public ZIP snapshot download (never executes hooks or scripts)
  const ghMatch = /^https:\/\/github\.com\/([A-Za-z0-9_.\-]+)\/([A-Za-z0-9_.\-]+?)(?:\.git)?\/?$/i.exec(
    urlCheck.parsed.toString()
  );
  if (ghMatch) {
    const archiveUrl = `https://codeload.github.com/${ghMatch[1]}/${ghMatch[2]}/zip/refs/heads/${encodeURIComponent(branch)}`;
    try {
      const res = await fetch(archiveUrl, {
        method: 'GET',
        redirect: 'manual',
        signal: AbortSignal.timeout(8000),
      });
      if (res.ok) {
        const arrBuf = await res.arrayBuffer();
        const zipResult = await ingestZipBuffer(Buffer.from(arrBuf));
        return {
          validatedUrl: urlCheck.parsed.toString(),
          branch,
          ...zipResult,
          fetchMode: 'github_archive_pull',
        };
      }
    } catch {
      // Offline/private environment -> explicit error instead of fabricating repository contents
    }
  }

  throw new Error(
    'Unable to fetch remote repository archive (offline, private, or non-GitHub URL). Provide exported source files or upload a ZIP snapshot for analysis.'
  );
}

export interface DiscoveredTechItem {
  name: string;
  category: string;
  confidence: 'confirmed' | 'strongly_suspected' | 'potential_weakness' | 'informational';
  evidenceFiles: string[];
}

export interface ProjectDiscoverySummary {
  technologies: DiscoveredTechItem[];
  entryPoints: string[];
  apiRoutes: string[];
  databaseFiles: string[];
  authModules: string[];
  ciCdFiles: string[];
  containerFiles: string[];
  testFiles: string[];
  configFiles: string[];
  packageManagers: string[];
  languagesBreakdown: Record<string, number>;
}

export function discoverProjectArchitecture(files: SseSourceFileEntry[]): ProjectDiscoverySummary {
  const techMap = new Map<string, { category: string; confidence: DiscoveredTechItem['confidence']; files: Set<string> }>();
  const addTech = (
    name: string,
    category: string,
    file: string,
    confidence: DiscoveredTechItem['confidence'] = 'confirmed'
  ) => {
    const existing = techMap.get(name);
    if (existing) {
      existing.files.add(file);
    } else {
      techMap.set(name, { category, confidence, files: new Set([file]) });
    }
  };

  const entryPoints: string[] = [];
  const apiRoutes: string[] = [];
  const databaseFiles: string[] = [];
  const authModules: string[] = [];
  const ciCdFiles: string[] = [];
  const containerFiles: string[] = [];
  const testFiles: string[] = [];
  const configFiles: string[] = [];
  const packageManagers = new Set<string>();
  const languagesBreakdown: Record<string, number> = {};

  for (const file of files) {
    languagesBreakdown[file.language] = (languagesBreakdown[file.language] || 0) + 1;
    const p = file.path;
    const lower = p.toLowerCase();
    const content = file.content;

    // File role classification
    if (/(^|\/)(index|main|app|server|manage|wsgi|asgi|program)\.(ts|tsx|js|jsx|py|java|go|cs|php|rb)$/i.test(lower)) {
      entryPoints.push(p);
    }
    if (/(\/api\/|\/routes\/|\/controllers\/|views\.py|urls\.py|router\.)/i.test(lower)) {
      apiRoutes.push(p);
    }
    if (/(\.sql$|\.prisma$|schema|migration|models\.py|drizzle|typeorm|sequelize)/i.test(lower)) {
      databaseFiles.push(p);
    }
    if (/(auth|login|session|jwt|oauth|rbac|permission|middleware)/i.test(lower)) {
      authModules.push(p);
    }
    if (/(\.github\/workflows\/|\.gitlab-ci\.yml|jenkinsfile|azure-pipelines)/i.test(lower)) {
      ciCdFiles.push(p);
      addTech(lower.includes('gitlab') ? 'GitLab CI' : 'GitHub Actions', 'CI/CD', p);
    }
    if (/(dockerfile|docker-compose|\.tf$|\.tfvars$|k8s|kubernetes|helm)/i.test(lower)) {
      containerFiles.push(p);
    }
    if (/(\.test\.|\.spec\.|\/__tests__\/|\/tests\/|test_.*\.py$)/i.test(lower)) {
      testFiles.push(p);
    }
    if (/(\.env|config\.|settings\.|next\.config|tsconfig|eslint|vite\.config)/i.test(lower)) {
      configFiles.push(p);
    }

    // Language tags
    if (file.language === 'typescript') addTech('TypeScript', 'Language', p);
    if (file.language === 'javascript') addTech('JavaScript / Node.js', 'Language', p);
    if (file.language === 'python') addTech('Python', 'Language', p);
    if (file.language === 'java') addTech('Java', 'Language', p);
    if (file.language === 'php') addTech('PHP', 'Language', p);
    if (file.language === 'go') addTech('Go', 'Language', p);
    if (file.language === 'csharp') addTech('C# / .NET', 'Language', p);
    if (file.language === 'rust') addTech('Rust', 'Language', p);
    if (file.language === 'ruby') addTech('Ruby', 'Language', p);
    if (file.language === 'sql') addTech('SQL / Relational Schema', 'Database', p);

    // Manifest & package inspection
    if (lower.endsWith('package.json')) {
      packageManagers.add('npm');
      addTech('npm / Node Ecosystem', 'Package Manager', p);
      try {
        const pkg = JSON.parse(content) as {
          dependencies?: Record<string, string>;
          devDependencies?: Record<string, string>;
        };
        const allDeps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
        if (allDeps.next) addTech('Next.js', 'Full-Stack Framework', p);
        if (allDeps.react) addTech('React', 'Frontend Framework', p);
        if (allDeps.vue) addTech('Vue.js', 'Frontend Framework', p);
        if (allDeps['@angular/core']) addTech('Angular', 'Frontend Framework', p);
        if (allDeps.express) addTech('Express.js', 'Backend Framework', p);
        if (allDeps.fastify) addTech('Fastify', 'Backend Framework', p);
        if (allDeps['@nestjs/core']) addTech('NestJS', 'Backend Framework', p);
        if (allDeps.prisma || allDeps['@prisma/client']) addTech('Prisma ORM', 'Database ORM', p);
        if (allDeps['drizzle-orm']) addTech('Drizzle ORM', 'Database ORM', p);
        if (allDeps.mongoose) addTech('MongoDB / Mongoose', 'Database', p);
        if (allDeps.pg) addTech('PostgreSQL (pg)', 'Database', p);
        if (allDeps.mysql2) addTech('MySQL', 'Database', p);
        if (allDeps.redis || allDeps.ioredis) addTech('Redis', 'Cache / Data Store', p);
        if (allDeps.jest || allDeps.vitest || allDeps.mocha) addTech('JS Test Framework (Jest/Vitest)', 'Testing', p);
      } catch {
        // invalid package.json will be caught by config analyzer
      }
    }
    if (lower.endsWith('requirements.txt') || lower.endsWith('pyproject.toml')) {
      packageManagers.add('pip/poetry');
      addTech('pip / PyPI', 'Package Manager', p);
      if (/django/i.test(content)) addTech('Django', 'Backend Framework', p);
      if (/fastapi/i.test(content)) addTech('FastAPI', 'Backend Framework', p);
      if (/flask/i.test(content)) addTech('Flask', 'Backend Framework', p);
      if (/sqlalchemy/i.test(content)) addTech('SQLAlchemy', 'Database ORM', p);
      if (/pytest/i.test(content)) addTech('pytest', 'Testing', p);
    }
    if (lower.endsWith('pom.xml') || lower.endsWith('build.gradle')) {
      packageManagers.add(lower.endsWith('pom.xml') ? 'maven' : 'gradle');
      if (/spring-boot/i.test(content)) addTech('Spring Boot', 'Backend Framework', p);
    }
    if (lower.endsWith('.csproj')) {
      packageManagers.add('nuget');
      addTech('.NET / NuGet', 'Backend Runtime', p);
    }
    if (lower.endsWith('composer.json')) {
      packageManagers.add('composer');
      if (/laravel/i.test(content)) addTech('Laravel', 'Backend Framework', p);
    }
    if (lower.endsWith('go.mod')) {
      packageManagers.add('go modules');
      if (/gin-gonic/i.test(content)) addTech('Gin Web Framework', 'Backend Framework', p);
    }
    if (lower.endsWith('cargo.toml')) {
      packageManagers.add('cargo');
    }
    if (lower.includes('dockerfile')) addTech('Docker', 'Containerization', p);
    if (lower.includes('docker-compose')) addTech('Docker Compose', 'Container Orchestration', p);
    if (lower.endsWith('.tf')) addTech('Terraform', 'Infrastructure as Code', p);
    if (lower.endsWith('androidmanifest.xml')) addTech('Android Mobile App', 'Mobile', p);
    if (/kind:\s*(Deployment|Service|Ingress|Pod|StatefulSet)/i.test(content)) {
      addTech('Kubernetes', 'Container Orchestration', p);
    }
    if (/graphql|buildSchema|ApolloServer/i.test(content)) {
      addTech('GraphQL API', 'API Technology', p, 'strongly_suspected');
    }
    if (/openapi|swagger/i.test(content) || lower.includes('openapi')) {
      addTech('OpenAPI / Swagger', 'API Specification', p);
    }
  }

  return {
    technologies: Array.from(techMap.entries()).map(([name, info]) => ({
      name,
      category: info.category,
      confidence: info.confidence,
      evidenceFiles: Array.from(info.files),
    })),
    entryPoints: entryPoints.slice(0, 50),
    apiRoutes: apiRoutes.slice(0, 80),
    databaseFiles: databaseFiles.slice(0, 50),
    authModules: authModules.slice(0, 50),
    ciCdFiles: ciCdFiles.slice(0, 30),
    containerFiles: containerFiles.slice(0, 30),
    testFiles: testFiles.slice(0, 50),
    configFiles: configFiles.slice(0, 50),
    packageManagers: Array.from(packageManagers),
    languagesBreakdown,
  };
}
