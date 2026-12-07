export interface ParsedNmapHost {
  addresses: Array<{ addr: string; addrtype: string }>;
  hostnames: string[];
  osMatches: string[];
  ports: Array<{
    port: number;
    protocol: string;
    state: string;
    service: string;
    product: string;
    version: string;
    banner: string;
  }>;
}

export interface ParsedNucleiMatch {
  templateId: string;
  name: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  matchedAt: string;
  matcherName: string;
  description: string;
  extractedResults: string[];
}

export interface ParsedFfufHit {
  word: string;
  url: string;
  statusCode: number;
  sizeBytes: number;
  words: number;
  lines: number;
  contentType: string;
  durationMs: number;
}

function extractAttr(tag: string, attr: string): string {
  const m = new RegExp(`${attr}="([^"]*)"`, 'i').exec(tag);
  return m ? m[1] : '';
}

export function parseNmapXml(xml: string): ParsedNmapHost[] {
  const hosts: ParsedNmapHost[] = [];
  const hostBlocks = xml.match(/<host\b[\s\S]*?<\/host>/gi) || [];

  for (const block of hostBlocks) {
    const addresses: ParsedNmapHost['addresses'] = [];
    const addrTags = block.match(/<address\b[^>]*>/gi) || [];
    for (const tag of addrTags) {
      const addr = extractAttr(tag, 'addr');
      const addrtype = extractAttr(tag, 'addrtype') || 'ipv4';
      if (addr) addresses.push({ addr, addrtype });
    }

    const hostnames: string[] = [];
    const hnTags = block.match(/<hostname\b[^>]*>/gi) || [];
    for (const tag of hnTags) {
      const name = extractAttr(tag, 'name');
      if (name) hostnames.push(name);
    }

    const osMatches: string[] = [];
    const osTags = block.match(/<osmatch\b[^>]*>/gi) || [];
    for (const tag of osTags) {
      const name = extractAttr(tag, 'name');
      const acc = extractAttr(tag, 'accuracy');
      if (name) osMatches.push(acc ? `${name} (${acc}%)` : name);
    }

    const ports: ParsedNmapHost['ports'] = [];
    const portBlocks = block.match(/<port\b[\s\S]*?<\/port>/gi) || [];
    for (const pBlock of portBlocks) {
      const portTag = pBlock.match(/<port\b[^>]*>/i)?.[0] || '';
      const port = parseInt(extractAttr(portTag, 'portid'), 10);
      const protocol = extractAttr(portTag, 'protocol') || 'tcp';
      if (Number.isNaN(port)) continue;

      const stateTag = pBlock.match(/<state\b[^>]*>/i)?.[0] || '';
      const state = extractAttr(stateTag, 'state') || 'unknown';

      const svcTag = pBlock.match(/<service\b[^>]*>/i)?.[0] || '';
      const service = extractAttr(svcTag, 'name') || 'unknown';
      const product = extractAttr(svcTag, 'product');
      const version = extractAttr(svcTag, 'version');
      const extraInfo = extractAttr(svcTag, 'extrainfo');

      const scriptOutputs = (pBlock.match(/<script\b[^>]*>/gi) || [])
        .map((s) => `${extractAttr(s, 'id')}: ${extractAttr(s, 'output')}`)
        .filter((s) => s.length > 2)
        .join(' | ');

      const banner = [product, version, extraInfo, scriptOutputs].filter(Boolean).join(' ').slice(0, 240);
      ports.push({ port, protocol, state, service, product, version, banner });
    }

    hosts.push({ addresses, hostnames, osMatches, ports });
  }

  return hosts;
}

export function parseNucleiJsonl(jsonlText: string): ParsedNucleiMatch[] {
  const matches: ParsedNucleiMatch[] = [];
  for (const rawLine of jsonlText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line.startsWith('{')) continue;
    try {
      const obj = JSON.parse(line) as {
        'template-id'?: string;
        'matched-at'?: string;
        'matcher-name'?: string;
        'extracted-results'?: string[];
        info?: { name?: string; severity?: string; description?: string };
      };
      const rawSev = (obj.info?.severity || 'info').toLowerCase();
      const severity: ParsedNucleiMatch['severity'] = ['critical', 'high', 'medium', 'low', 'info'].includes(rawSev)
        ? (rawSev as ParsedNucleiMatch['severity'])
        : 'info';
      matches.push({
        templateId: obj['template-id'] || 'nuclei-template',
        name: obj.info?.name || obj['template-id'] || 'Nuclei Detection',
        severity,
        matchedAt: obj['matched-at'] || '',
        matcherName: obj['matcher-name'] || '',
        description: obj.info?.description || '',
        extractedResults: Array.isArray(obj['extracted-results']) ? obj['extracted-results'] : [],
      });
    } catch {
      // ignore non-json status lines
    }
  }
  return matches;
}

export function parseFfufJson(jsonText: string): ParsedFfufHit[] {
  try {
    const parsed = JSON.parse(jsonText) as {
      results?: Array<{
        input?: { FUZZ?: string };
        url?: string;
        status?: number;
        length?: number;
        words?: number;
        lines?: number;
        'content-type'?: string;
        duration?: number;
      }>;
    };
    if (!Array.isArray(parsed.results)) return [];
    return parsed.results.map((r) => ({
      word: r.input?.FUZZ || '',
      url: r.url || '',
      statusCode: Number(r.status || 0),
      sizeBytes: Number(r.length || 0),
      words: Number(r.words || 0),
      lines: Number(r.lines || 0),
      contentType: r['content-type'] || '',
      durationMs: r.duration ? Math.max(1, Math.round(r.duration / 1_000_000)) : 1,
    }));
  } catch {
    return [];
  }
}

export function parseGobusterText(output: string, baseUrl: string): ParsedFfufHit[] {
  const hits: ParsedFfufHit[] = [];
  const cleanBase = baseUrl.replace(/\/FUZZ.*$/i, '').replace(/\/+$/, '');
  for (const rawLine of output.split(/\r?\n/)) {
    const line = rawLine.replace(/\x1b\[[0-9;]*m/g, '').trim();
    const m = /^((?:https?:\/\/[^\s]+)|(?:\/[^\s]+))\s+\(Status:\s*(\d+)\)\s+\[Size:\s*(\d+)\]/i.exec(line);
    if (m) {
      const target = m[1];
      const word = target.startsWith('http') ? target.split('/').pop() || target : target.replace(/^\//, '');
      const fullUrl = target.startsWith('http') ? target : `${cleanBase}${target}`;
      hits.push({
        word,
        url: fullUrl,
        statusCode: Number(m[2]),
        sizeBytes: Number(m[3]),
        words: 0,
        lines: 0,
        contentType: '',
        durationMs: 1,
      });
    }
  }
  return hits;
}
