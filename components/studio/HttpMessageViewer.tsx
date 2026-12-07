'use client';

import React, { useMemo, useState } from 'react';
import { Code, Eye, FileText, ListTree } from 'lucide-react';

export interface HttpInspectorPayload {
  method?: string;
  url?: string;
  statusCode?: number | null;
  headers?: Record<string, string> | string;
  body?: string;
  contentType?: string;
  durationMs?: number;
  sizeBytes?: number;
}

type InspectorTab = 'raw' | 'headers' | 'params' | 'body' | 'rendered';

function parseHeaders(headers?: Record<string, string> | string): Record<string, string> {
  if (!headers) return {};
  if (typeof headers === 'string') {
    try {
      const parsed = JSON.parse(headers);
      return parsed && typeof parsed === 'object' ? (parsed as Record<string, string>) : {};
    } catch {
      return {};
    }
  }
  return headers;
}

export default function HttpMessageViewer({
  title,
  kind,
  payload,
  emptyMessage = 'Select or execute a request to inspect message details.',
  maxHeightClass = 'max-h-[360px]',
}: {
  title: string;
  kind: 'request' | 'response';
  payload: HttpInspectorPayload | null;
  emptyMessage?: string;
  maxHeightClass?: string;
}) {
  const [tab, setTab] = useState<InspectorTab>('raw');

  const headerMap = useMemo(() => parseHeaders(payload?.headers), [payload]);
  const headerEntries = useMemo(() => Object.entries(headerMap), [headerMap]);

  const queryParams = useMemo(() => {
    if (!payload?.url) return [];
    try {
      const u = new URL(payload.url);
      return Array.from(u.searchParams.entries());
    } catch {
      return [];
    }
  }, [payload]);

  const bodyParams = useMemo(() => {
    const body = payload?.body || '';
    if (!body.trim()) return [];
    try {
      if (body.trim().startsWith('{')) {
        const obj = JSON.parse(body) as Record<string, unknown>;
        return Object.entries(obj).map(([k, v]) => [k, typeof v === 'string' ? v : JSON.stringify(v)] as [string, string]);
      }
      if (body.includes('=')) {
        return Array.from(new URLSearchParams(body).entries());
      }
    } catch {
      // ignore non-structured body
    }
    return [];
  }, [payload]);

  const rawText = useMemo(() => {
    if (!payload) return '';
    const firstLine =
      kind === 'request'
        ? `${payload.method || 'GET'} ${payload.url || '/'} HTTP/1.1`
        : `HTTP/1.1 ${payload.statusCode ?? 0}`;
    const hdrLines = headerEntries.map(([k, v]) => `${k}: ${v}`).join('\n');
    return `${firstLine}${hdrLines ? `\n${hdrLines}` : ''}\n\n${payload.body || ''}`;
  }, [payload, kind, headerEntries]);

  const isHtml = useMemo(() => {
    const ct = (payload?.contentType || headerMap['content-type'] || '').toLowerCase();
    return ct.includes('text/html') || /<!doctype html|<html/i.test(payload?.body || '');
  }, [payload, headerMap]);

  if (!payload) {
    return (
      <div className="bg-[#070b14] border border-slate-800/80 rounded-lg p-6 text-xs text-slate-500 text-center">
        {emptyMessage}
      </div>
    );
  }

  return (
    <div className="bg-[#070b14] border border-slate-800/90 rounded-lg overflow-hidden flex flex-col">
      <div className="px-3 py-2 bg-[#090f1d] border-b border-slate-800/80 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-xs">
          <span className="font-semibold text-white">{title}</span>
          {kind === 'response' && payload.statusCode !== undefined && payload.statusCode !== null && (
            <span
              className={`font-mono text-[11px] tabular-nums ${
                payload.statusCode >= 500
                  ? 'text-rose-400'
                  : payload.statusCode >= 400
                    ? 'text-amber-300'
                    : payload.statusCode >= 200
                      ? 'text-emerald-400'
                      : 'text-sky-400'
              }`}
            >
              HTTP {payload.statusCode}
              {payload.sizeBytes !== undefined ? ` · ${payload.sizeBytes}B` : ''}
              {payload.durationMs !== undefined ? ` · ${payload.durationMs}ms` : ''}
            </span>
          )}
        </div>

        <div className="inline-flex bg-[#070b14] border border-slate-800 rounded p-0.5 text-[11px]">
          {(
            [
              ['raw', 'Raw', Code],
              ['headers', `Headers (${headerEntries.length})`, ListTree],
              ['params', `Params (${queryParams.length + bodyParams.length})`, ListTree],
              ['body', 'Body', FileText],
              ...(kind === 'response' && isHtml ? [['rendered', 'Rendered', Eye] as const] : []),
            ] as Array<readonly [InspectorTab, string, React.ComponentType<{ className?: string }>]>
          ).map(([id, label, Icon]) => (
            <button
              key={id}
              onClick={() => setTab(id)}
              className={`px-2 py-0.5 rounded flex items-center gap-1 transition-colors ${
                tab === id ? 'bg-sky-600 text-white' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Icon className="w-3 h-3" />
              <span>{label}</span>
            </button>
          ))}
        </div>
      </div>

      <div className={`overflow-auto ${maxHeightClass} text-xs`}>
        {tab === 'raw' && (
          <pre className="p-3 font-mono text-[11px] text-slate-200 whitespace-pre-wrap break-all leading-relaxed">
            {rawText}
          </pre>
        )}

        {tab === 'headers' && (
          <table className="w-full text-left font-mono text-[11px]">
            <thead className="bg-[#090f1d] text-slate-400 sticky top-0">
              <tr>
                <th className="p-2 border-b border-slate-800">Header Name</th>
                <th className="p-2 border-b border-slate-800">Value</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {headerEntries.length === 0 ? (
                <tr>
                  <td colSpan={2} className="p-4 text-center text-slate-500">
                    No headers recorded.
                  </td>
                </tr>
              ) : (
                headerEntries.map(([k, v]) => (
                  <tr key={k}>
                    <td className="p-2 text-sky-400 align-top whitespace-nowrap">{k}</td>
                    <td className="p-2 text-slate-200 break-all">{String(v)}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        )}

        {tab === 'params' && (
          <div className="p-3 space-y-3 font-mono text-[11px]">
            <div>
              <div className="text-slate-400 mb-1">Query Parameters ({queryParams.length})</div>
              {queryParams.length === 0 ? (
                <div className="text-slate-500">No URL query parameters</div>
              ) : (
                <div className="border border-slate-800 rounded divide-y divide-slate-800/60">
                  {queryParams.map(([k, v], idx) => (
                    <div key={`${k}-${idx}`} className="grid grid-cols-3 gap-2 p-2">
                      <span className="text-sky-400">{k}</span>
                      <span className="col-span-2 text-slate-200 break-all">{v}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
            <div>
              <div className="text-slate-400 mb-1">Body Fields ({bodyParams.length})</div>
              {bodyParams.length === 0 ? (
                <div className="text-slate-500">No structured JSON or form body parameters</div>
              ) : (
                <div className="border border-slate-800 rounded divide-y divide-slate-800/60">
                  {bodyParams.map(([k, v], idx) => (
                    <div key={`${k}-${idx}`} className="grid grid-cols-3 gap-2 p-2">
                      <span className="text-cyan-400">{k}</span>
                      <span className="col-span-2 text-slate-200 break-all">{v}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}

        {tab === 'body' && (
          <pre className="p-3 font-mono text-[11px] text-slate-200 whitespace-pre-wrap break-all leading-relaxed">
            {payload.body || '(empty body)'}
          </pre>
        )}

        {tab === 'rendered' && isHtml && (
          <div className="bg-white">
            <div className="px-3 py-1 bg-[#090f1d] border-b border-slate-800 text-[10px] font-mono text-amber-300">
              Strict Sandboxed Preview (Scripts, navigation, and same-origin access disabled)
            </div>
            <iframe
              sandbox=""
              srcDoc={payload.body || ''}
              title={`${title} Sandboxed HTML Preview`}
              className="w-full h-72 border-0 bg-white"
            />
          </div>
        )}
      </div>
    </div>
  );
}
