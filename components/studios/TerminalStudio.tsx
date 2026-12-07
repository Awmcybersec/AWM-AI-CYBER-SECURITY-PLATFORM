'use client';

import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Eraser,
  FileText,
  FolderOpen,
  History,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  Save,
  Send,
  ShieldAlert,
  Square,
  Terminal,
  Wrench,
} from 'lucide-react';
import { apiFetch, getAuthToken } from '../awm-api';
import type {
  EngagementRecord,
  ExecutionRuntimeRecord,
  TerminalExecutionRecord,
  TerminalSessionRecord,
  ToolCapabilityInfo,
} from '@/lib/types';

interface RuntimeWithTools extends ExecutionRuntimeRecord {
  tools: ToolCapabilityInfo[];
}

interface PtyStatusSnapshot {
  exists: boolean;
  status: 'running' | 'closed';
  pid: number | null;
  cwd: string;
  scrollback: string;
  history: string[];
  exitCode: number | null;
}

function stripAnsiForDisplay(input: string): string {
  return input
    .replace(/\x1b\[[0-9;?]*[A-Za-z]/g, '')
    .replace(/\x1b\][^\x07]*(\x07|\x1b\\)/g, '')
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '');
}

export default function TerminalStudio() {
  const [engagements, setEngagements] = useState<EngagementRecord[]>([]);
  const [runtimes, setRuntimes] = useState<RuntimeWithTools[]>([]);
  const [sessions, setSessions] = useState<TerminalSessionRecord[]>([]);
  const [activeSessionId, setActiveSessionId] = useState<string | null>(null);
  const [executions, setExecutions] = useState<TerminalExecutionRecord[]>([]);
  const [selectedRuntimeId, setSelectedRuntimeId] = useState('runtime-awm-kali');
  const [selectedEngagementId, setSelectedEngagementId] = useState('engagement-local-lab');
  const [consoleTab, setConsoleTab] = useState<'pty' | 'oneshot'>('pty');

  // Interactive PTY state
  const [ptyOutput, setPtyOutput] = useState('');
  const [ptyStatus, setPtyStatus] = useState<'connecting' | 'running' | 'closed'>('closed');
  const [ptyPid, setPtyPid] = useState<number | null>(null);
  const [ptyCwd, setPtyCwd] = useState('/workspace/engagement-local-lab');
  const [ptyInput, setPtyInput] = useState('');
  const [cmdHistory, setCmdHistory] = useState<string[]>([]);
  const [historyIdx, setHistoryIdx] = useState(-1);

  // One-shot command bar
  const [commandInput, setCommandInput] = useState('nmap -sT -p 3000 127.0.0.1');
  const [workspaceFiles, setWorkspaceFiles] = useState<Array<{ name: string; isDir: boolean; size: number }>>([]);
  const [fileNameInput, setFileNameInput] = useState('notes.txt');
  const [fileContentInput, setFileContentInput] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const terminalViewportRef = useRef<HTMLPreElement | null>(null);
  const streamAbortRef = useRef<AbortController | null>(null);

  const loadWorkspaceFiles = useCallback(async (engId: string) => {
    try {
      const res = await apiFetch<{ files: Array<{ name: string; isDir: boolean; size: number }> }>(
        `/api/terminal?action=files&engagementId=${encodeURIComponent(engId)}`
      );
      setWorkspaceFiles(res.files || []);
    } catch {
      // ignore
    }
  }, []);

  const refreshAll = useCallback(
    async (sessionIdOverride?: string | null) => {
      try {
        const [engRes, rtRes, sessRes] = await Promise.all([
          apiFetch<{ engagements: EngagementRecord[] }>('/api/engagements').catch(() => ({ engagements: [] })),
          apiFetch<{ runtimes: RuntimeWithTools[] }>('/api/runtimes').catch(() => ({ runtimes: [] })),
          apiFetch<{ sessions: TerminalSessionRecord[] }>(
            `/api/terminal?engagementId=${encodeURIComponent(selectedEngagementId)}`
          ).catch(() => ({ sessions: [] })),
        ]);
        setEngagements(engRes.engagements || []);
        const rtList = rtRes.runtimes || [];
        setRuntimes(rtList);
        setSessions(sessRes.sessions || []);

        const targetSession = sessionIdOverride ?? activeSessionId ?? sessRes.sessions?.[0]?.id ?? null;
        if (targetSession) {
          setActiveSessionId(targetSession);
          const exRes = await apiFetch<{ executions: TerminalExecutionRecord[]; pty?: PtyStatusSnapshot | null }>(
            `/api/terminal?sessionId=${encodeURIComponent(targetSession)}&engagementId=${encodeURIComponent(selectedEngagementId)}`
          ).catch(() => ({ executions: [], pty: null }));
          setExecutions(exRes.executions || []);
          if (exRes.pty?.history) setCmdHistory(exRes.pty.history);
        }
      } catch {
        // ignore
      }
    },
    [activeSessionId, selectedEngagementId]
  );

  // Initial load + auto-create Kali session if none exists
  useEffect(() => {
    let active = true;
    Promise.all([
      apiFetch<{ engagements: EngagementRecord[] }>('/api/engagements').catch(() => ({ engagements: [] })),
      apiFetch<{ runtimes: RuntimeWithTools[] }>('/api/runtimes').catch(() => ({ runtimes: [] })),
      apiFetch<{ sessions: TerminalSessionRecord[] }>(
        `/api/terminal?engagementId=${encodeURIComponent(selectedEngagementId)}`
      ).catch(() => ({ sessions: [] })),
      apiFetch<{ files: Array<{ name: string; isDir: boolean; size: number }> }>(
        `/api/terminal?action=files&engagementId=${encodeURIComponent(selectedEngagementId)}`
      ).catch(() => ({ files: [] })),
    ])
      .then(async ([engRes, rtRes, sessRes, filesRes]) => {
        if (!active) return;
        setEngagements(engRes.engagements || []);
        const rtList = rtRes.runtimes || [];
        setRuntimes(rtList);
        const preferred = rtList.find((r) => r.runtime_type === 'managed_kali' && r.status === 'OPERATIONAL');
        if (preferred) setSelectedRuntimeId(preferred.id);

        setWorkspaceFiles(filesRes.files || []);
        let currentSessions = sessRes.sessions || [];
        let firstId = currentSessions[0]?.id || null;

        if (!firstId) {
          try {
            const created = await apiFetch<{ session: TerminalSessionRecord }>('/api/terminal', {
              method: 'POST',
              body: JSON.stringify({
                action: 'create_session',
                engagementId: selectedEngagementId,
                runtimeId: preferred?.id || 'runtime-awm-kali',
                title: 'Kali Interactive Shell #1',
              }),
            });
            if (!active) return;
            firstId = created.session.id;
            currentSessions = [created.session];
          } catch {
            // ignore if user lacks lead_analyst permission
          }
        }
        setSessions(currentSessions);
        if (firstId) {
          setActiveSessionId(firstId);
          apiFetch<{ executions: TerminalExecutionRecord[] }>(
            `/api/terminal?sessionId=${encodeURIComponent(firstId)}&engagementId=${encodeURIComponent(selectedEngagementId)}`
          )
            .then((exRes) => {
              if (active) setExecutions(exRes.executions || []);
            })
            .catch(() => {});
        }
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [selectedEngagementId]);

  // Connect real-time SSE stream whenever activeSessionId & Kali runtime selected
  const isKaliMode = selectedRuntimeId === 'runtime-awm-kali';
  useEffect(() => {
    if (!activeSessionId || !isKaliMode) {
      streamAbortRef.current?.abort();
      return;
    }

    let active = true;
    const controller = new AbortController();
    streamAbortRef.current = controller;

    const token = getAuthToken();
    const url = `/api/terminal/stream?mode=pty&sessionId=${encodeURIComponent(activeSessionId)}&engagementId=${encodeURIComponent(selectedEngagementId)}`;

    void Promise.resolve().then(() => {
      if (!active) return;
      setPtyStatus('connecting');
      setError(null);
    });

    fetch(url, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      signal: controller.signal,
    })
      .then(async (res) => {
        if (!res.ok || !res.body) {
          const msg = await res.text().catch(() => `HTTP ${res.status}`);
          throw new Error(msg);
        }
        const reader = res.body.getReader();
        const decoder = new TextDecoder();
        let buffer = '';

        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });

          const events = buffer.split('\n\n');
          buffer = events.pop() || '';
          for (const rawEv of events) {
            const lines = rawEv.split('\n');
            let evType = 'message';
            let dataStr = '';
            for (const l of lines) {
              if (l.startsWith('event:')) evType = l.slice(6).trim();
              else if (l.startsWith('data:')) dataStr += l.slice(5).trim();
            }
            if (!dataStr) continue;
            try {
              const payload = JSON.parse(dataStr) as {
                status?: 'running' | 'closed';
                pid?: number | null;
                cwd?: string;
                scrollback?: string;
                history?: string[];
                chunk?: string;
              };
              if (evType === 'snapshot') {
                setPtyStatus(payload.status === 'running' ? 'running' : 'closed');
                setPtyPid(payload.pid ?? null);
                if (payload.cwd) setPtyCwd(payload.cwd);
                setPtyOutput(stripAnsiForDisplay(payload.scrollback || ''));
                if (payload.history) setCmdHistory(payload.history);
              } else if (evType === 'data' && payload.chunk) {
                setPtyStatus('running');
                setPtyOutput((prev) => {
                  const next = prev + stripAnsiForDisplay(payload.chunk || '');
                  return next.length > 96_000 ? next.slice(-96_000) : next;
                });
              } else if (evType === 'exit') {
                setPtyStatus('closed');
              }
            } catch {
              // ignore non-json keepalive
            }
          }
        }
      })
      .catch((err) => {
        if (err instanceof Error && err.name === 'AbortError') return;
        setPtyStatus('closed');
        setError(err instanceof Error ? err.message : 'Terminal stream disconnected');
      });

    return () => {
      active = false;
      controller.abort();
    };
  }, [activeSessionId, selectedEngagementId, isKaliMode]);

  // Auto-scroll PTY output
  useEffect(() => {
    const el = terminalViewportRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [ptyOutput]);

  // Live poll while any one-shot command is queued or running
  const hasRunning = executions.some((e) => e.status === 'running' || e.status === 'queued');
  useEffect(() => {
    if (!hasRunning || !activeSessionId) return;
    const timer = setInterval(() => {
      apiFetch<{ executions: TerminalExecutionRecord[] }>(
        `/api/terminal?sessionId=${encodeURIComponent(activeSessionId)}&engagementId=${encodeURIComponent(selectedEngagementId)}`
      )
        .then((res) => setExecutions(res.executions || []))
        .catch(() => {});
    }, 650);
    return () => clearInterval(timer);
  }, [hasRunning, activeSessionId, selectedEngagementId]);

  const createSession = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<{ session: TerminalSessionRecord }>('/api/terminal', {
        method: 'POST',
        body: JSON.stringify({
          action: 'create_session',
          engagementId: selectedEngagementId,
          runtimeId: selectedRuntimeId,
          title: `Kali Shell ${sessions.length + 1}`,
        }),
      });
      setPtyOutput('');
      await refreshAll(res.session.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create terminal session');
    } finally {
      setBusy(false);
    }
  };

  const sendPtyLine = async (lineToSend?: string) => {
    const cmd = (lineToSend ?? ptyInput).replace(/\r?\n$/, '');
    if (!activeSessionId) return;
    setError(null);
    try {
      if (cmd.trim()) {
        setCmdHistory((prev) => [cmd, ...prev.filter((c) => c !== cmd)].slice(0, 60));
        setHistoryIdx(-1);
      }
      await apiFetch('/api/terminal', {
        method: 'POST',
        body: JSON.stringify({
          action: 'pty_input',
          sessionId: activeSessionId,
          engagementId: selectedEngagementId,
          data: cmd + '\n',
        }),
      });
      if (lineToSend === undefined) setPtyInput('');
      setTimeout(() => loadWorkspaceFiles(selectedEngagementId), 400);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to send command to PTY');
    }
  };

  const sendPtySignal = async (signal: 'SIGINT' | 'SIGTERM') => {
    if (!activeSessionId) return;
    setError(null);
    try {
      await apiFetch('/api/terminal', {
        method: 'POST',
        body: JSON.stringify({
          action: 'pty_signal',
          sessionId: activeSessionId,
          engagementId: selectedEngagementId,
          signal,
        }),
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Signal failed');
    }
  };

  const resetPty = async () => {
    if (!activeSessionId) return;
    setBusy(true);
    setError(null);
    try {
      setPtyOutput('');
      await apiFetch('/api/terminal', {
        method: 'POST',
        body: JSON.stringify({
          action: 'pty_reset',
          sessionId: activeSessionId,
          engagementId: selectedEngagementId,
        }),
      });
      // Re-trigger SSE subscription cleanly by toggling activeSessionId
      const sid = activeSessionId;
      setActiveSessionId(null);
      setTimeout(() => setActiveSessionId(sid), 60);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to reset PTY');
    } finally {
      setBusy(false);
    }
  };

  const executeOneShotCommand = async () => {
    if (!commandInput.trim()) return;
    setBusy(true);
    setError(null);
    try {
      let sessId = activeSessionId;
      if (!sessId) {
        const created = await apiFetch<{ session: TerminalSessionRecord }>('/api/terminal', {
          method: 'POST',
          body: JSON.stringify({
            action: 'create_session',
            engagementId: selectedEngagementId,
            runtimeId: selectedRuntimeId,
            title: 'Primary Console',
          }),
        });
        sessId = created.session.id;
        setActiveSessionId(sessId);
      }

      await apiFetch('/api/terminal', {
        method: 'POST',
        body: JSON.stringify({
          action: 'execute',
          sessionId: sessId,
          runtimeId: selectedRuntimeId,
          engagementId: selectedEngagementId,
          commandLine: commandInput.trim(),
        }),
      });
      await refreshAll(sessId);
      setTimeout(() => loadWorkspaceFiles(selectedEngagementId), 400);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Command execution failed');
    } finally {
      setBusy(false);
    }
  };

  const killExecution = async (execId: string) => {
    setError(null);
    try {
      await apiFetch('/api/terminal', {
        method: 'POST',
        body: JSON.stringify({ action: 'kill', execId }),
      });
      await refreshAll(activeSessionId);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to cancel execution');
    }
  };

  const readWorkspaceFile = async (relPath: string) => {
    setError(null);
    try {
      const res = await apiFetch<{ path: string; content: string }>(
        `/api/terminal?action=read_file&engagementId=${encodeURIComponent(selectedEngagementId)}&path=${encodeURIComponent(relPath)}`
      );
      setFileNameInput(res.path);
      setFileContentInput(res.content);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to read file');
    }
  };

  const saveWorkspaceFile = async () => {
    if (!fileNameInput.trim()) return;
    setError(null);
    try {
      await apiFetch('/api/terminal', {
        method: 'POST',
        body: JSON.stringify({
          action: 'write_file',
          engagementId: selectedEngagementId,
          path: fileNameInput.trim(),
          content: fileContentInput,
        }),
      });
      await loadWorkspaceFiles(selectedEngagementId);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to write workspace file');
    }
  };

  const currentRuntime = runtimes.find((r) => r.id === selectedRuntimeId) || runtimes[0];

  return (
    <div className="space-y-3">
      {/* Header & Runtime Selector */}
      <div className="bg-[#0c1322] border border-slate-800 rounded-lg p-3.5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="font-mono text-[11px] font-semibold text-sky-400 uppercase tracking-wider">
              AWM // KALI LINUX REAL-TIME TERMINAL STUDIO (LEAD ANALYST &amp; ADMIN)
            </div>
            <h1 className="text-base font-semibold text-white">
              Interactive Kali Linux Bash PTY Console &amp; Engagement Workspace
            </h1>
            <p className="text-xs text-slate-400">
              Genuine <code className="text-sky-300">Kali GNU/Linux Rolling</code> chroot sandbox running as non-root{' '}
              <code className="text-emerald-300">awmkali (uid=10001)</code>, live SSE PTY streaming, Ctrl+C signal control, and persistent workspace files.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <select
              value={selectedEngagementId}
              onChange={(e) => {
                setSelectedEngagementId(e.target.value);
                loadWorkspaceFiles(e.target.value);
              }}
              className="px-2.5 py-1.5 bg-[#070b14] border border-slate-700 rounded text-slate-200"
            >
              {engagements.map((eng) => (
                <option key={eng.id} value={eng.id}>
                  {eng.name} ({eng.status})
                </option>
              ))}
            </select>
            <select
              value={selectedRuntimeId}
              onChange={(e) => {
                setSelectedRuntimeId(e.target.value);
                if (e.target.value !== 'runtime-awm-kali') setConsoleTab('oneshot');
              }}
              className="px-2.5 py-1.5 bg-[#070b14] border border-slate-700 rounded text-slate-200 font-mono"
            >
              {runtimes.map((rt) => (
                <option key={rt.id} value={rt.id}>
                  {rt.name} [{rt.status}]
                </option>
              ))}
            </select>
            <button
              onClick={createSession}
              disabled={busy}
              className="px-2.5 py-1.5 bg-[#111a2e] hover:bg-sky-700 border border-slate-700 text-slate-200 rounded flex items-center gap-1"
            >
              <Plus className="w-3.5 h-3.5" /> New Shell
            </button>
          </div>
        </div>

        {/* Session Tabs + Mode Switcher */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/80 pt-2.5">
          <div className="flex flex-wrap items-center gap-1.5">
            {sessions.length === 0 ? (
              <span className="text-xs text-slate-500">Click New Shell to initialize a Kali PTY session.</span>
            ) : (
              sessions.map((s) => (
                <button
                  key={s.id}
                  onClick={() => refreshAll(s.id)}
                  className={`px-2.5 py-1 rounded text-xs font-mono flex items-center gap-1.5 border ${
                    activeSessionId === s.id
                      ? 'bg-sky-600/20 border-sky-500/50 text-sky-300'
                      : 'bg-[#070b14] border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <Terminal className="w-3 h-3" /> {s.title}
                </button>
              ))
            )}
          </div>

          <div className="flex items-center gap-1 bg-[#070b14] border border-slate-800 rounded p-0.5 text-xs font-mono">
            <button
              onClick={() => setConsoleTab('pty')}
              disabled={!isKaliMode}
              className={`px-2.5 py-1 rounded ${
                consoleTab === 'pty' && isKaliMode ? 'bg-sky-600 text-white' : 'text-slate-400 disabled:opacity-40'
              }`}
            >
              Interactive Bash PTY
            </button>
            <button
              onClick={() => setConsoleTab('oneshot')}
              className={`px-2.5 py-1 rounded ${
                consoleTab === 'oneshot' || !isKaliMode ? 'bg-sky-600 text-white' : 'text-slate-400'
              }`}
            >
              Structured Command Log ({executions.length})
            </button>
          </div>
        </div>

        {error && (
          <div className="p-2.5 bg-rose-950/40 border border-rose-500/40 rounded text-xs text-rose-300">{error}</div>
        )}
      </div>

      {/* Main Split: Terminal Console | Workspace File Manager & Installed Tools */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        <div className="lg:col-span-8 bg-[#0c1322] border border-slate-800 rounded-lg p-3 space-y-3">
          {consoleTab === 'pty' && isKaliMode ? (
            <>
              {/* Live PTY Status & Signal Bar */}
              <div className="flex flex-wrap items-center justify-between gap-2 bg-[#070b14] border border-slate-800 rounded px-3 py-2 text-[11px] font-mono">
                <div className="flex flex-wrap items-center gap-3">
                  <span className="flex items-center gap-1.5">
                    <span
                      className={`w-2 h-2 rounded-full ${
                        ptyStatus === 'running'
                          ? 'bg-emerald-400'
                          : ptyStatus === 'connecting'
                            ? 'bg-amber-400'
                            : 'bg-rose-400'
                      }`}
                    />
                    <span className="text-slate-200 uppercase">PTY {ptyStatus}</span>
                  </span>
                  <span className="text-slate-400">PID: {ptyPid ?? '—'}</span>
                  <span className="text-sky-300">CWD: {ptyCwd}</span>
                </div>
                <div className="flex items-center gap-1.5">
                  <button
                    onClick={() => sendPtySignal('SIGINT')}
                    className="px-2 py-1 bg-amber-950/60 hover:bg-amber-900 border border-amber-500/40 text-amber-300 rounded flex items-center gap-1"
                    title="Send SIGINT (Ctrl+C) to active foreground command"
                  >
                    <ShieldAlert className="w-3 h-3" /> Ctrl+C (SIGINT)
                  </button>
                  <button
                    onClick={() => sendPtySignal('SIGTERM')}
                    className="px-2 py-1 bg-rose-950/60 hover:bg-rose-900 border border-rose-500/40 text-rose-300 rounded flex items-center gap-1"
                    title="Terminate foreground process"
                  >
                    <Square className="w-2.5 h-2.5 fill-current" /> Kill FG
                  </button>
                  <button
                    onClick={() => setPtyOutput('')}
                    className="px-2 py-1 bg-[#0c1322] hover:bg-slate-800 border border-slate-700 text-slate-300 rounded flex items-center gap-1"
                  >
                    <Eraser className="w-3 h-3" /> Clear
                  </button>
                  <button
                    onClick={resetPty}
                    disabled={busy}
                    className="px-2 py-1 bg-[#0c1322] hover:bg-slate-800 border border-slate-700 text-slate-300 rounded flex items-center gap-1"
                  >
                    <RotateCcw className="w-3 h-3" /> Reset Shell
                  </button>
                </div>
              </div>

              {/* Terminal Viewport */}
              <pre
                ref={terminalViewportRef}
                className="bg-[#05080f] border border-slate-800 rounded-md p-3.5 font-mono text-[12px] leading-relaxed text-emerald-300 h-[430px] overflow-y-auto whitespace-pre-wrap break-words"
              >
                {ptyOutput || 'Connecting to AWM Managed Kali Linux Bash PTY...'}
              </pre>

              {/* Interactive Command Input Bar */}
              <div className="flex items-center gap-2">
                <span className="font-mono text-xs text-cyan-400 pl-1 shrink-0">awmkali@kali:~$</span>
                <input
                  value={ptyInput}
                  onChange={(e) => setPtyInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      e.preventDefault();
                      sendPtyLine();
                    } else if (e.key === 'ArrowUp' && cmdHistory.length > 0) {
                      e.preventDefault();
                      const nextIdx = Math.min(cmdHistory.length - 1, historyIdx + 1);
                      setHistoryIdx(nextIdx);
                      setPtyInput(cmdHistory[nextIdx] || '');
                    } else if (e.key === 'ArrowDown') {
                      e.preventDefault();
                      const nextIdx = historyIdx - 1;
                      setHistoryIdx(nextIdx);
                      setPtyInput(nextIdx < 0 ? '' : cmdHistory[nextIdx] || '');
                    } else if (e.key === 'c' && e.ctrlKey) {
                      e.preventDefault();
                      sendPtySignal('SIGINT');
                    }
                  }}
                  placeholder="Type bash command (Up/Down for history, Ctrl+C to interrupt)..."
                  className="flex-1 px-3 py-2 text-xs font-mono bg-[#070b14] border border-slate-700 rounded text-slate-100"
                />
                <button
                  onClick={() => sendPtyLine()}
                  disabled={!activeSessionId || ptyStatus !== 'running'}
                  className="px-3.5 py-2 bg-sky-600 hover:bg-sky-500 disabled:opacity-45 text-white text-xs font-medium rounded flex items-center gap-1.5"
                >
                  <Send className="w-3.5 h-3.5" /> Send
                </button>
              </div>

              {/* Quick Kali Command Bar & History */}
              <div className="flex flex-wrap items-center gap-1.5 text-[11px] font-mono">
                <span className="text-slate-500 flex items-center gap-1">
                  <History className="w-3 h-3" /> Quick:
                </span>
                {[
                  'whoami && id && pwd',
                  'cat /etc/os-release',
                  'ls -la',
                  'nmap -sT -p 3000 127.0.0.1',
                  'whatweb http://127.0.0.1:3000/api/fixtures/site',
                  'curl -I http://127.0.0.1:3000/api/health',
                ].map((sample) => (
                  <button
                    key={sample}
                    onClick={() => sendPtyLine(sample)}
                    className="px-2 py-0.5 bg-[#070b14] hover:bg-[#111a2e] border border-slate-800 rounded text-slate-300"
                  >
                    {sample}
                  </button>
                ))}
              </div>
            </>
          ) : (
            <>
              {/* One-Shot Structured Command Execution Bar (Works across Kali, Local Server, Agents & Cloud) */}
              <div className="flex items-center gap-2">
                <span className="font-mono text-xs text-sky-400 pl-1">$</span>
                <input
                  value={commandInput}
                  onChange={(e) => setCommandInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') executeOneShotCommand();
                  }}
                  placeholder="e.g. nmap -sT -p 3000 127.0.0.1 or python3 --version"
                  className="flex-1 px-3 py-2 text-xs font-mono bg-[#070b14] border border-slate-700 rounded text-slate-100"
                />
                <button
                  onClick={executeOneShotCommand}
                  disabled={busy}
                  className="px-3.5 py-2 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded flex items-center gap-1.5"
                >
                  <Play className="w-3.5 h-3.5" /> Execute
                </button>
                <button
                  onClick={() => refreshAll(activeSessionId)}
                  className="p-2 bg-[#070b14] border border-slate-800 rounded text-slate-300 hover:text-white"
                  title="Refresh output"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                </button>
              </div>

              {/* Structured Execution History */}
              <div className="space-y-2.5 max-h-[500px] overflow-y-auto pr-1">
                {executions.length === 0 ? (
                  <div className="p-10 text-center text-xs text-slate-500 bg-[#070b14] border border-slate-800 rounded font-mono">
                    No structured executions recorded in this session yet.
                  </div>
                ) : (
                  executions.map((ex) => (
                    <div key={ex.id} className="bg-[#070b14] border border-slate-800 rounded-md overflow-hidden">
                      <div className="px-3 py-1.5 bg-[#090f1d] border-b border-slate-800 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
                        <div className="text-sky-300 truncate max-w-md">
                          $ {ex.command}{' '}
                          {(() => {
                            try {
                              return (JSON.parse(ex.args_json) as string[]).join(' ');
                            } catch {
                              return '';
                            }
                          })()}
                        </div>
                        <div className="flex items-center gap-3 text-slate-400 tabular-nums">
                          <span>PID: {ex.pid ?? '—'}</span>
                          <span>Exit: {ex.exit_code ?? '—'}</span>
                          <span>{ex.duration_ms ? `${ex.duration_ms}ms` : ''}</span>
                          <span
                            className={
                              ex.status === 'completed'
                                ? 'text-emerald-400'
                                : ex.status === 'running' || ex.status === 'queued'
                                  ? 'text-amber-300'
                                  : 'text-rose-400'
                            }
                          >
                            {ex.status.toUpperCase()}
                          </span>
                          {(ex.status === 'running' || ex.status === 'queued') && (
                            <button
                              onClick={() => killExecution(ex.id)}
                              className="px-2 py-0.5 bg-rose-700 hover:bg-rose-600 text-white rounded flex items-center gap-1"
                            >
                              <Square className="w-2.5 h-2.5 fill-current" /> Kill
                            </button>
                          )}
                        </div>
                      </div>
                      {(ex.stdout_log || ex.stderr_log) && (
                        <pre className="p-3 text-[11px] font-mono text-slate-200 whitespace-pre-wrap break-all max-h-64 overflow-y-auto">
                          {ex.stdout_log}
                          {ex.stderr_log ? `\n[STDERR]\n${ex.stderr_log}` : ''}
                        </pre>
                      )}
                    </div>
                  ))
                )}
              </div>
            </>
          )}
        </div>

        {/* Right: Confined Workspace File Manager + Available Binaries */}
        <div className="lg:col-span-4 space-y-3">
          <div className="bg-[#0c1322] border border-slate-800 rounded-lg p-3 space-y-2.5 text-xs">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-white flex items-center gap-1.5">
                <FolderOpen className="w-3.5 h-3.5 text-sky-400" /> Workspace Files (/workspace)
              </span>
              <button
                onClick={() => loadWorkspaceFiles(selectedEngagementId)}
                className="text-[11px] text-sky-400"
              >
                Refresh
              </button>
            </div>
            <div className="max-h-36 overflow-y-auto space-y-1 font-mono text-[11px]">
              {workspaceFiles.length === 0 ? (
                <p className="text-slate-500 py-2">Workspace empty. Create or write a file below.</p>
              ) : (
                workspaceFiles.map((f) => (
                  <button
                    key={f.name}
                    onClick={() => !f.isDir && readWorkspaceFile(f.name)}
                    className="w-full px-2 py-1 bg-[#070b14] hover:bg-[#111a2e] border border-slate-800 rounded flex items-center justify-between text-left"
                  >
                    <span className="text-slate-200 flex items-center gap-1.5 truncate">
                      <FileText className="w-3 h-3 text-slate-400" /> {f.name}
                    </span>
                    <span className="text-slate-500 tabular-nums">{f.size}B</span>
                  </button>
                ))
              )}
            </div>
            <div className="space-y-1.5 pt-1 border-t border-slate-800">
              <div className="flex gap-1.5">
                <input
                  value={fileNameInput}
                  onChange={(e) => setFileNameInput(e.target.value)}
                  placeholder="filename.txt"
                  className="flex-1 px-2 py-1 text-[11px] font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
                />
                <button
                  onClick={saveWorkspaceFile}
                  className="px-2.5 py-1 bg-sky-600 hover:bg-sky-500 text-white rounded text-[11px] flex items-center gap-1"
                >
                  <Save className="w-3 h-3" /> Save
                </button>
              </div>
              <textarea
                rows={4}
                value={fileContentInput}
                onChange={(e) => setFileContentInput(e.target.value)}
                placeholder="Write wordlist, target list, or notes inside /workspace..."
                className="w-full p-2 text-[11px] font-mono bg-[#070b14] border border-slate-800 rounded text-slate-200"
              />
            </div>
          </div>

          <div className="bg-[#0c1322] border border-slate-800 rounded-lg p-3 space-y-2 text-xs">
            <div className="font-semibold text-white flex items-center gap-1.5">
              <Wrench className="w-3.5 h-3.5 text-sky-400" /> Tools on {currentRuntime?.name || 'Runtime'}
            </div>
            <div className="flex flex-wrap gap-1.5 font-mono text-[11px]">
              {(currentRuntime?.tools || []).map((t) => (
                <button
                  key={t.binary}
                  onClick={() => {
                    const cmd = `${t.binary} ${t.binary === 'ffuf' ? '-V' : t.binary === 'nuclei' ? '-version' : t.binary === 'dig' ? '-v' : t.binary === 'gobuster' ? '-h' : '--version'}`;
                    if (consoleTab === 'pty' && isKaliMode) {
                      setPtyInput(cmd);
                    } else {
                      setCommandInput(cmd);
                    }
                  }}
                  className={`px-2 py-1 rounded border ${
                    t.installed
                      ? 'bg-emerald-950/30 border-emerald-500/30 text-emerald-300 hover:border-sky-400'
                      : 'bg-[#070b14] border-slate-800 text-slate-500'
                  }`}
                  title={t.version || 'Not installed'}
                >
                  {t.binary}
                </button>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
