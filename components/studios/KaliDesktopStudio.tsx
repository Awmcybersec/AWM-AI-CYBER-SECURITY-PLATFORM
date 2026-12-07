'use client';

import React, { useCallback, useEffect, useRef, useState } from 'react';
import dynamic from 'next/dynamic';
import type RFBType from '@novnc/novnc';
import type { VncConnectionState } from './NoVncCanvasStage';
import {
  Activity,
  AlertTriangle,
  AppWindow,
  ArrowDown,
  ArrowLeft,
  ArrowRight,
  ArrowUp,
  Clipboard,
  Download,
  FolderOpen,
  Keyboard,
  Maximize2,
  Minimize2,
  Monitor,
  MousePointerClick,
  Play,
  PlugZap,
  RefreshCw,
  RotateCcw,
  RotateCw,
  Send,
  Square,
  Terminal as TerminalIcon,
  Touchpad,
  Upload,
  Wrench,
} from 'lucide-react';
import { apiFetch, getAuthToken } from '../awm-api';
import type { DesktopAppInfo, HostResourceTelemetry } from '@/lib/types';

interface DesktopStatus {
  status: 'running' | 'stopped' | 'failed' | 'runtime_stopped' | 'rootfs_missing';
  display: string;
  vncPort: number;
  vncRunning: boolean;
  xfceRunning: boolean;
  resolution: string;
  dpi: number;
  pid: number | null;
  xfcePid: number | null;
  startedAt: string | null;
  lastActiveAt: string | null;
  recoveryNote: string | null;
  homeDir: string;
  workspaceDir: string;
  error?: string;
}

interface KaliFileEntry {
  name: string;
  relPath: string;
  type: 'dir' | 'file';
  size: number;
  mtime: string;
}

const RESOLUTIONS = ['1280x800', '1440x900', '1600x900', '1920x1080'] as const;

const X11_KEYSYMS = {
  Shift_L: { keysym: 0xffe1, code: 'ShiftLeft' },
  Control_L: { keysym: 0xffe3, code: 'ControlLeft' },
  Alt_L: { keysym: 0xffe9, code: 'AltLeft' },
  Super_L: { keysym: 0xffeb, code: 'MetaLeft' },
  Escape: { keysym: 0xff1b, code: 'Escape' },
  Tab: { keysym: 0xff09, code: 'Tab' },
  Return: { keysym: 0xff0d, code: 'Enter' },
  BackSpace: { keysym: 0xff08, code: 'Backspace' },
  Up: { keysym: 0xff52, code: 'ArrowUp' },
  Down: { keysym: 0xff54, code: 'ArrowDown' },
  Left: { keysym: 0xff51, code: 'ArrowLeft' },
  Right: { keysym: 0xff53, code: 'ArrowRight' },
} as const;

const NoVncCanvasStage = dynamic(() => import('./NoVncCanvasStage'), {
  ssr: false,
  loading: () => (
    <div className="w-full h-full flex items-center justify-center text-xs font-mono text-sky-300">
      Loading AWM noVNC Display Engine...
    </div>
  ),
});

export default function KaliDesktopStudio() {
  const [desktop, setDesktop] = useState<DesktopStatus | null>(null);
  const [apps, setApps] = useState<DesktopAppInfo[]>([]);
  const [hostResources, setHostResources] = useState<HostResourceTelemetry | null>(null);
  const [selectedResolution, setSelectedResolution] = useState<string>('1280x800');
  const [fitToScreen, setFitToScreen] = useState(true);
  const [vncState, setVncState] = useState<VncConnectionState>('disconnected');
  const [vncDetail, setVncDetail] = useState<string>('Session ready');
  const [wsSession, setWsSession] = useState<{
    url: string | null;
    nonce: number;
    display: string;
    resolution: string;
  }>({ url: null, nonce: 0, display: ':1', resolution: '1280x800' });
  const [busy, setBusy] = useState(false);
  const [installingPkg, setInstallingPkg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [confirmReset, setConfirmReset] = useState(false);
  const [isFullscreen, setIsFullscreen] = useState(false);

  // Side drawer tabs
  const [activeDrawer, setActiveDrawer] = useState<'apps' | 'clipboard' | 'files' | 'telemetry' | null>('apps');

  // Touch & keyboard-first ergonomics state
  const [touchBarOpen, setTouchBarOpen] = useState(true);
  const [stickyMods, setStickyMods] = useState<{ ctrl: boolean; alt: boolean; shift: boolean; superKey: boolean }>({
    ctrl: false,
    alt: false,
    shift: false,
    superKey: false,
  });
  const [softText, setSoftText] = useState('');
  const [dragLocked, setDragLocked] = useState(false);
  const [virtualPointer, setVirtualPointer] = useState<{ normX: number; normY: number }>({ normX: 0.5, normY: 0.5 });

  // Clipboard state
  const [clipboardText, setClipboardText] = useState('');

  // File manager state
  const [fileScope, setFileScope] = useState<'home' | 'workspace'>('home');
  const [filePath, setFilePath] = useState('');
  const [files, setFiles] = useState<KaliFileEntry[]>([]);
  const [rootLabel, setRootLabel] = useState('/home/awmkali');

  const viewportWrapperRef = useRef<HTMLDivElement | null>(null);
  const canvasHostRef = useRef<HTMLDivElement | null>(null);
  const rfbRef = useRef<RFBType | null>(null);
  const lastTouchPosRef = useRef<{ x: number; y: number } | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const connectingLockRef = useRef(false);

  const loadDesktopState = useCallback(async () => {
    try {
      const res = await apiFetch<{
        desktop: DesktopStatus;
        apps: DesktopAppInfo[];
        hostResources: HostResourceTelemetry;
      }>('/api/kali/desktop');
      setDesktop(res.desktop);
      setApps(res.apps || []);
      setHostResources(res.hostResources || null);
      if (res.desktop?.resolution) {
        setSelectedResolution(res.desktop.resolution);
      }
      return res.desktop;
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to inspect Kali Desktop');
      return null;
    }
  }, []);

  const loadFiles = useCallback(async (scope = fileScope, rel = filePath) => {
    try {
      const qs = new URLSearchParams({ scope, path: rel });
      const res = await apiFetch<{
        scope: 'home' | 'workspace';
        rootLabel: string;
        currentPath: string;
        entries: KaliFileEntry[];
      }>(`/api/kali/desktop/files?${qs.toString()}`);
      setFiles(res.entries || []);
      setFilePath(res.currentPath || '');
      setRootLabel(res.rootLabel || (scope === 'home' ? '/home/awmkali' : '/workspace'));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to list Kali files');
    }
  }, [filePath, fileScope]);

  const disconnectViewer = useCallback(() => {
    setWsSession((prev) => ({ ...prev, url: null }));
    if (rfbRef.current) {
      try {
        rfbRef.current.disconnect();
      } catch {
        // ignore
      }
      rfbRef.current = null;
    }
    setVncState('disconnected');
    setVncDetail('Viewer disconnected (XFCE4 session stays running in Kali)');
  }, []);

  const connectViewer = useCallback(async () => {
    if (connectingLockRef.current) return;
    connectingLockRef.current = true;
    setError(null);
    setVncState('connecting');
    setVncDetail('Issuing one-time VNC WebSocket ticket...');

    try {
      const ticketRes = await apiFetch<{ wsPath: string; display: string; resolution: string }>('/api/kali/desktop', {
        method: 'POST',
        body: JSON.stringify({ action: 'ws_ticket' }),
      });

      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const wsUrl = `${proto}//${window.location.host}${ticketRes.wsPath}`;

      setVncDetail(`Opening RFB stream · ${ticketRes.display} (${ticketRes.resolution})...`);
      setWsSession((prev) => ({
        url: wsUrl,
        nonce: prev.nonce + 1,
        display: ticketRes.display || ':1',
        resolution: ticketRes.resolution || '1280x800',
      }));
    } catch (err) {
      setVncState('error');
      const msg = err instanceof Error ? err.message : 'VNC connection failed';
      setVncDetail(msg);
      setError(msg);
    } finally {
      connectingLockRef.current = false;
    }
  }, []);

  const handleRfbChange = useCallback((rfb: RFBType | null) => {
    rfbRef.current = rfb;
  }, []);

  const handleVncStateChange = useCallback((state: VncConnectionState, detail: string) => {
    setVncState(state);
    setVncDetail(detail);
    if (state === 'error') {
      setError(detail);
    }
  }, []);

  const handleHostElement = useCallback((el: HTMLDivElement | null) => {
    canvasHostRef.current = el;
  }, []);

  useEffect(() => {
    let active = true;
    apiFetch<{
      desktop: DesktopStatus;
      apps: DesktopAppInfo[];
      hostResources: HostResourceTelemetry;
    }>('/api/kali/desktop')
      .then((res) => {
        if (!active) return;
        setDesktop(res.desktop);
        setApps(res.apps || []);
        setHostResources(res.hostResources || null);
        if (res.desktop?.resolution) {
          setSelectedResolution(res.desktop.resolution);
        }
        if (res.desktop?.vncRunning && !rfbRef.current) {
          void connectViewer();
        }
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : 'Failed to inspect Kali Desktop');
      });
    return () => {
      active = false;
    };
  }, [connectViewer]);

  useEffect(() => {
    if (activeDrawer !== 'files') return;
    let active = true;
    const qs = new URLSearchParams({ scope: fileScope, path: filePath });
    apiFetch<{
      scope: 'home' | 'workspace';
      rootLabel: string;
      currentPath: string;
      entries: KaliFileEntry[];
    }>(`/api/kali/desktop/files?${qs.toString()}`)
      .then((res) => {
        if (!active) return;
        setFiles(res.entries || []);
        setFilePath(res.currentPath || '');
        setRootLabel(res.rootLabel || (fileScope === 'home' ? '/home/awmkali' : '/workspace'));
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : 'Failed to list Kali files');
      });
    return () => {
      active = false;
    };
  }, [activeDrawer, fileScope, filePath]);

  useEffect(() => {
    const onFs = () => {
      const fsActive = Boolean(document.fullscreenElement);
      setIsFullscreen(fsActive);
      const navKb = (navigator as Navigator & {
        keyboard?: { lock?: (keys: string[]) => Promise<void>; unlock?: () => void };
      }).keyboard;
      if (fsActive) {
        void navKb?.lock?.(['Tab', 'Escape', 'AltLeft', 'AltRight', 'MetaLeft', 'KeyW', 'KeyT']).catch(() => {});
      } else {
        try {
          navKb?.unlock?.();
        } catch {
          // ignore
        }
      }
    };
    document.addEventListener('fullscreenchange', onFs);
    return () => {
      document.removeEventListener('fullscreenchange', onFs);
    };
  }, []);

  const handleBootstrapKali = async () => {
    setBusy(true);
    setError(null);
    setNotice('Bootstrapping official kalilinux/kali-rolling + XFCE4 + TigerVNC rootfs (this takes ~1-3 minutes)...');
    try {
      const res = await apiFetch<{ ok?: boolean; error?: string; output?: string }>('/api/runtimes', {
        method: 'POST',
        body: JSON.stringify({ action: 'bootstrap_kali' }),
      });
      if (res?.ok === false) {
        throw new Error(res.error || res.output || 'Kali Linux bootstrap failed');
      }
      await loadDesktopState();
      setNotice('Official Kali Linux Rolling + XFCE4 + TigerVNC runtime is ready.');
    } catch (err) {
      setNotice(null);
      setError(err instanceof Error ? err.message : 'Kali Linux bootstrap failed');
    } finally {
      setBusy(false);
    }
  };

  const handleLifecycle = async (action: 'start' | 'stop' | 'restart' | 'reset_workspace') => {
    setBusy(true);
    setError(null);
    setNotice(null);
    setConfirmReset(false);
    try {
      if (action === 'stop') {
        disconnectViewer();
      }
      const res = await apiFetch<{ desktop: DesktopStatus }>('/api/kali/desktop', {
        method: 'POST',
        body: JSON.stringify({ action, resolution: selectedResolution }),
      });
      setDesktop(res.desktop);
      await loadDesktopState();
      if (action === 'start' || action === 'restart' || action === 'reset_workspace') {
        await connectViewer();
      }
      if (action === 'reset_workspace') {
        setNotice('XFCE4 layout reset cleanly. Personal /home/awmkali and /workspace files were preserved.');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : `Desktop ${action} failed`);
    } finally {
      setBusy(false);
    }
  };

  const handleResize = async (newRes: string) => {
    setSelectedResolution(newRes);
    if (!desktop?.vncRunning) return;
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<{ desktop: DesktopStatus }>('/api/kali/desktop', {
        method: 'POST',
        body: JSON.stringify({ action: 'resize', resolution: newRes }),
      });
      setDesktop(res.desktop);
      if (vncState !== 'connected') {
        await connectViewer();
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Resize failed');
    } finally {
      setBusy(false);
    }
  };

  const toggleFullscreen = async () => {
    if (!viewportWrapperRef.current) return;
    if (!document.fullscreenElement) {
      await viewportWrapperRef.current.requestFullscreen().catch(() => {});
    } else {
      await document.exitFullscreen().catch(() => {});
    }
  };

  const sendX11KeySequence = async (keySpec: string) => {
    setError(null);
    try {
      await apiFetch('/api/kali/desktop', {
        method: 'POST',
        body: JSON.stringify({ action: 'send_key', key: keySpec }),
      });
      rfbRef.current?.focus();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to send key sequence');
    }
  };

  const toggleStickyMod = (mod: 'ctrl' | 'alt' | 'shift' | 'superKey') => {
    const next = !stickyMods[mod];
    setStickyMods((prev) => ({ ...prev, [mod]: next }));
    const rfb = rfbRef.current;
    if (!rfb) return;
    const spec =
      mod === 'ctrl'
        ? X11_KEYSYMS.Control_L
        : mod === 'alt'
          ? X11_KEYSYMS.Alt_L
          : mod === 'shift'
            ? X11_KEYSYMS.Shift_L
            : X11_KEYSYMS.Super_L;
    rfb.sendKey(spec.keysym, spec.code, next);
    rfb.focus();
  };

  const sendRfbSingleKey = (keysym: number, code: string) => {
    const rfb = rfbRef.current;
    if (!rfb) return;
    rfb.sendKey(keysym, code, true);
    rfb.sendKey(keysym, code, false);
    // Auto-release sticky modifiers after key stroke
    if (stickyMods.ctrl) {
      rfb.sendKey(X11_KEYSYMS.Control_L.keysym, X11_KEYSYMS.Control_L.code, false);
    }
    if (stickyMods.alt) {
      rfb.sendKey(X11_KEYSYMS.Alt_L.keysym, X11_KEYSYMS.Alt_L.code, false);
    }
    if (stickyMods.shift) {
      rfb.sendKey(X11_KEYSYMS.Shift_L.keysym, X11_KEYSYMS.Shift_L.code, false);
    }
    if (stickyMods.superKey) {
      rfb.sendKey(X11_KEYSYMS.Super_L.keysym, X11_KEYSYMS.Super_L.code, false);
    }
    setStickyMods({ ctrl: false, alt: false, shift: false, superKey: false });
    rfb.focus();
  };

  const sendSoftKeyboardText = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!softText) return;
    setError(null);
    try {
      await apiFetch('/api/kali/desktop', {
        method: 'POST',
        body: JSON.stringify({ action: 'send_key', text: softText }),
      });
      setSoftText('');
      rfbRef.current?.focus();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Text injection failed');
    }
  };

  const dispatchCanvasPointer = (
    type: 'mousemove' | 'mousedown' | 'mouseup' | 'wheel',
    opts: { normX?: number; normY?: number; button?: number; deltaY?: number } = {}
  ) => {
    const canvas = canvasHostRef.current?.querySelector('canvas');
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    const nx = Math.max(0.01, Math.min(0.99, opts.normX ?? virtualPointer.normX));
    const ny = Math.max(0.01, Math.min(0.99, opts.normY ?? virtualPointer.normY));
    const clientX = rect.left + nx * rect.width;
    const clientY = rect.top + ny * rect.height;

    if (type === 'wheel') {
      canvas.dispatchEvent(
        new WheelEvent('wheel', {
          bubbles: true,
          cancelable: true,
          clientX,
          clientY,
          deltaY: opts.deltaY ?? 120,
        })
      );
      return;
    }

    canvas.dispatchEvent(
      new MouseEvent(type, {
        bubbles: true,
        cancelable: true,
        clientX,
        clientY,
        button: opts.button ?? 0,
        buttons: type === 'mousedown' ? ((opts.button ?? 0) === 2 ? 2 : 1) : 0,
      })
    );
  };

  const triggerSyntheticClick = (button: 0 | 2, double = false) => {
    dispatchCanvasPointer('mousemove');
    dispatchCanvasPointer('mousedown', { button });
    dispatchCanvasPointer('mouseup', { button });
    if (double) {
      setTimeout(() => {
        dispatchCanvasPointer('mousedown', { button });
        dispatchCanvasPointer('mouseup', { button });
      }, 65);
    }
  };

  const toggleDragLock = () => {
    if (!dragLocked) {
      dispatchCanvasPointer('mousedown', { button: 0 });
      setDragLocked(true);
    } else {
      dispatchCanvasPointer('mouseup', { button: 0 });
      setDragLocked(false);
    }
  };

  const handleLaunchApp = async (app: DesktopAppInfo) => {
    setError(null);
    setNotice(null);
    try {
      if (!desktop?.vncRunning) {
        await handleLifecycle('start');
      }
      await apiFetch('/api/kali/desktop', {
        method: 'POST',
        body: JSON.stringify({ action: 'launch_app', appId: app.id }),
      });
      setNotice(`Launched ${app.name} inside Kali Desktop (${desktop?.display || ':1'}).`);
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to launch ${app.name}`);
    }
  };

  const handleInstallApp = async (packageName: string) => {
    setInstallingPkg(packageName);
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch<{
        installResult: { ok: boolean; exitCode: number | null; output: string };
        apps: DesktopAppInfo[];
      }>('/api/kali/desktop', {
        method: 'POST',
        body: JSON.stringify({ action: 'install_app', packageName }),
      });
      setApps(res.apps || []);
      if (res.installResult.ok) {
        setNotice(`Package "${packageName}" installed and persisted to ./data/kali-packages.json.`);
      } else {
        setError(`APT install "${packageName}" exited with ${res.installResult.exitCode}.`);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to install ${packageName}`);
    } finally {
      setInstallingPkg(null);
    }
  };

  const pullClipboard = async () => {
    setError(null);
    try {
      const res = await apiFetch<{ text: string }>('/api/kali/desktop', {
        method: 'POST',
        body: JSON.stringify({ action: 'clipboard_get' }),
      });
      setClipboardText(res.text || '');
      if (res.text && navigator.clipboard) {
        navigator.clipboard.writeText(res.text).catch(() => {});
      }
      setNotice('Pulled current Kali X11 clipboard into AWM panel.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Clipboard read failed');
    }
  };

  const pushClipboard = async () => {
    setError(null);
    try {
      await apiFetch('/api/kali/desktop', {
        method: 'POST',
        body: JSON.stringify({ action: 'clipboard_set', text: clipboardText }),
      });
      rfbRef.current?.clipboardPasteFrom(clipboardText);
      setNotice('Copied text into Kali X11 clipboard.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Clipboard write failed');
    }
  };

  const handleUploadFile = async (file: File | undefined) => {
    if (!file) return;
    setError(null);
    setNotice(null);
    try {
      const form = new FormData();
      form.append('scope', fileScope);
      form.append('path', filePath);
      form.append('file', file);
      const res = await apiFetch<{ kaliPath: string; sizeBytes: number }>('/api/kali/desktop/files', {
        method: 'POST',
        body: form,
      });
      setNotice(`Uploaded ${res.kaliPath} (${res.sizeBytes} bytes).`);
      await loadFiles(fileScope, filePath);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Upload failed');
    } finally {
      if (fileInputRef.current) fileInputRef.current.value = '';
    }
  };

  const handleDownloadFile = async (entry: KaliFileEntry) => {
    setError(null);
    try {
      const token = getAuthToken();
      const qs = new URLSearchParams({ scope: fileScope, download: entry.relPath });
      const res = await fetch(`/api/kali/desktop/files?${qs.toString()}`, {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      });
      if (!res.ok) throw new Error(`HTTP ${res.status} downloading file`);
      const blob = await res.blob();
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = entry.name;
      a.click();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'File download failed');
    }
  };

  const pressureWarn = hostResources?.warnings?.[0];

  return (
    <div className="space-y-4">
      {/* Top Command Toolbar */}
      <div className="bg-[#0c1322] border border-slate-800 rounded-lg p-3.5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3 min-w-0">
          <div className="p-2 rounded-lg bg-[#070b14] border border-slate-800 shrink-0">
            <Monitor className="w-5 h-5 text-sky-400" />
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <h1 className="text-sm font-semibold text-white">AWM Kali Linux Full Desktop (XFCE4 + TigerVNC)</h1>
              <span
                className={`inline-flex items-center gap-1.5 px-2 py-0.5 text-[11px] font-mono rounded border ${
                  vncState === 'connected'
                    ? 'border-emerald-500/40 bg-emerald-950/30 text-emerald-300'
                    : vncState === 'connecting'
                      ? 'border-sky-500/40 bg-sky-950/30 text-sky-300'
                      : desktop?.vncRunning
                        ? 'border-amber-500/40 bg-amber-950/30 text-amber-300'
                        : 'border-slate-700 bg-[#070b14] text-slate-400'
                }`}
              >
                <span
                  className={`w-1.5 h-1.5 rounded-full ${
                    vncState === 'connected'
                      ? 'bg-emerald-400'
                      : vncState === 'connecting'
                        ? 'bg-sky-400 animate-pulse'
                        : desktop?.vncRunning
                          ? 'bg-amber-400'
                          : 'bg-slate-500'
                  }`}
                />
                {vncState === 'connected'
                  ? 'LIVE STREAM'
                  : vncState === 'connecting'
                    ? 'CONNECTING'
                    : desktop?.vncRunning
                      ? 'DESKTOP RUNNING (DETACHED)'
                      : desktop?.status?.toUpperCase() || 'STOPPED'}
              </span>
            </div>
            <p className="text-xs text-slate-400 truncate mt-0.5">{vncDetail}</p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          {desktop?.status === 'rootfs_missing' ? (
            <button
              onClick={handleBootstrapKali}
              disabled={busy}
              className="min-h-[40px] px-3 py-1.5 bg-amber-700 hover:bg-amber-600 disabled:opacity-50 text-white font-medium rounded flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <Wrench className="w-3.5 h-3.5" /> {busy ? 'Bootstrapping Kali...' : 'Bootstrap Kali Linux'}
            </button>
          ) : !desktop?.vncRunning ? (
            <button
              onClick={() => handleLifecycle('start')}
              disabled={busy}
              className="min-h-[40px] px-3 py-1.5 bg-emerald-700 hover:bg-emerald-600 disabled:opacity-50 text-white font-medium rounded flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <Play className="w-3.5 h-3.5" /> Start &amp; Connect Desktop
            </button>
          ) : vncState === 'connected' ? (
            <button
              onClick={disconnectViewer}
              className="min-h-[40px] px-3 py-1.5 bg-[#070b14] hover:bg-[#111a2e] border border-slate-700 text-slate-200 rounded flex items-center gap-1.5 whitespace-nowrap shrink-0"
              title="Close browser viewer without stopping XFCE4"
            >
              <PlugZap className="w-3.5 h-3.5 text-amber-400" /> Disconnect Viewer
            </button>
          ) : (
            <button
              onClick={connectViewer}
              disabled={busy}
              className="min-h-[40px] px-3 py-1.5 bg-sky-600 hover:bg-sky-500 text-white font-medium rounded flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <PlugZap className="w-3.5 h-3.5" /> Reconnect Viewer
            </button>
          )}

          <button
            onClick={() => handleLifecycle('restart')}
            disabled={busy}
            className="min-h-[40px] px-3 py-1.5 bg-[#070b14] hover:bg-[#111a2e] border border-slate-700 text-slate-200 rounded flex items-center gap-1.5 whitespace-nowrap shrink-0"
          >
            <RotateCw className="w-3.5 h-3.5 text-sky-400" /> Restart
          </button>

          {desktop?.vncRunning && (
            <button
              onClick={() => handleLifecycle('stop')}
              disabled={busy}
              className="min-h-[40px] px-3 py-1.5 bg-rose-800 hover:bg-rose-700 text-white rounded flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <Square className="w-3 h-3 fill-current" /> Stop Desktop
            </button>
          )}

          {!confirmReset ? (
            <button
              onClick={() => setConfirmReset(true)}
              disabled={busy}
              className="min-h-[40px] px-2.5 py-1.5 bg-[#070b14] hover:bg-[#111a2e] border border-slate-700 text-slate-300 rounded flex items-center gap-1 whitespace-nowrap shrink-0"
              title="Reset XFCE4 panel & session layout (Admin)"
            >
              <RotateCcw className="w-3.5 h-3.5 text-amber-400" /> Reset Layout
            </button>
          ) : (
            <button
              onClick={() => handleLifecycle('reset_workspace')}
              disabled={busy}
              className="min-h-[40px] px-2.5 py-1.5 bg-amber-700 hover:bg-amber-600 text-white rounded flex items-center gap-1 whitespace-nowrap shrink-0"
            >
              Confirm Reset XFCE
            </button>
          )}

          <select
            value={selectedResolution}
            onChange={(e) => handleResize(e.target.value)}
            aria-label="Desktop Resolution"
            className="min-h-[40px] px-2.5 py-1.5 bg-[#070b14] border border-slate-700 rounded text-slate-200 font-mono"
          >
            {RESOLUTIONS.map((r) => (
              <option key={r} value={r}>
                {r}
              </option>
            ))}
          </select>

          <button
            onClick={() => setFitToScreen((v) => !v)}
            className={`min-h-[40px] px-2.5 py-1.5 border rounded whitespace-nowrap shrink-0 ${
              fitToScreen
                ? 'bg-sky-600/20 border-sky-500/40 text-sky-300'
                : 'bg-[#070b14] border-slate-700 text-slate-300'
            }`}
          >
            {fitToScreen ? 'Fit: ON' : 'Fit: 1:1'}
          </button>

          <button
            onClick={() => setTouchBarOpen((v) => !v)}
            className={`min-h-[40px] px-2.5 py-1.5 border rounded flex items-center gap-1 whitespace-nowrap shrink-0 ${
              touchBarOpen
                ? 'bg-sky-600/20 border-sky-500/40 text-sky-300'
                : 'bg-[#070b14] border-slate-700 text-slate-300'
            }`}
          >
            <Touchpad className="w-3.5 h-3.5" /> Touch &amp; Keys
          </button>

          <button
            onClick={toggleFullscreen}
            className="min-h-[40px] px-2.5 py-1.5 bg-[#070b14] hover:bg-[#111a2e] border border-slate-700 text-slate-200 rounded flex items-center gap-1 whitespace-nowrap shrink-0"
            aria-label="Toggle Fullscreen"
          >
            {isFullscreen ? <Minimize2 className="w-3.5 h-3.5" /> : <Maximize2 className="w-3.5 h-3.5" />}
          </button>
        </div>
      </div>

      {pressureWarn && (
        <div className="p-2.5 bg-amber-950/35 border border-amber-500/40 rounded text-xs text-amber-200 flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
          <span>{pressureWarn}</span>
        </div>
      )}

      {error && (
        <div className="p-2.5 bg-rose-950/40 border border-rose-500/40 rounded text-xs text-rose-300">{error}</div>
      )}
      {notice && (
        <div className="p-2.5 bg-emerald-950/35 border border-emerald-500/40 rounded text-xs text-emerald-300">{notice}</div>
      )}

      {/* Drawer Selector Strip */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5 text-xs">
          {(
            [
              { id: 'apps', label: 'Apps & Installer', icon: AppWindow },
              { id: 'clipboard', label: 'Clipboard Sync', icon: Clipboard },
              { id: 'files', label: 'Kali Files & Workspace', icon: FolderOpen },
              { id: 'telemetry', label: 'Host Resources', icon: Activity },
            ] as const
          ).map((tab) => {
            const Icon = tab.icon;
            const active = activeDrawer === tab.id;
            return (
              <button
                key={tab.id}
                onClick={() => setActiveDrawer(active ? null : tab.id)}
                className={`min-h-[38px] px-3 py-1.5 rounded border flex items-center gap-1.5 whitespace-nowrap shrink-0 ${
                  active
                    ? 'bg-sky-600/20 border-sky-500/40 text-sky-300 font-medium'
                    : 'bg-[#0c1322] border-slate-800 text-slate-300 hover:bg-[#111a2e]'
                }`}
              >
                <Icon className="w-3.5 h-3.5" /> {tab.label}
              </button>
            );
          })}
        </div>

        <button
          onClick={() => loadDesktopState()}
          className="min-h-[38px] px-3 py-1.5 text-xs bg-[#0c1322] hover:bg-[#111a2e] border border-slate-800 rounded text-slate-300 flex items-center gap-1.5 whitespace-nowrap shrink-0"
        >
          <RefreshCw className="w-3.5 h-3.5 text-sky-400" /> Refresh State
        </button>
      </div>

      {/* Main Viewport + Optional Drawer */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
        <div
          ref={viewportWrapperRef}
          className={`${activeDrawer ? 'xl:col-span-8' : 'xl:col-span-12'} bg-[#070b14] border border-slate-800 rounded-lg overflow-hidden flex flex-col`}
        >
          {/* VNC Canvas Stage */}
          <div className="relative w-full min-h-[520px] h-[64vh] bg-black flex items-center justify-center overflow-auto">
            <NoVncCanvasStage
              wsUrl={wsSession.url}
              connectNonce={wsSession.nonce}
              displayLabel={wsSession.display}
              resolutionLabel={wsSession.resolution}
              fitToScreen={fitToScreen}
              onRfbChange={handleRfbChange}
              onStateChange={handleVncStateChange}
              onClipboard={setClipboardText}
              onHostElement={handleHostElement}
            />

            {vncState !== 'connected' && (
              <div className="absolute inset-0 flex flex-col items-center justify-center bg-[#070b14]/95 p-6 text-center space-y-4">
                <Monitor className="w-10 h-10 text-sky-400" />
                <div className="space-y-1 max-w-md">
                  <h2 className="text-sm font-semibold text-white">
                    {desktop?.status === 'rootfs_missing'
                      ? 'Kali Linux Rootfs Not Yet Installed'
                      : desktop?.vncRunning
                        ? 'Kali XFCE4 Desktop is running on DISPLAY :1'
                        : 'AWM Kali Full Desktop is Ready'}
                  </h2>
                  <p className="text-xs text-slate-400">
                    {desktop?.status === 'rootfs_missing' ? (
                      <>
                        Official <code className="text-amber-300">kalilinux/kali-rolling</code> rootfs is not yet
                        present at <code className="text-sky-300">/opt/awm-kali/rootfs</code>. Bootstrap it once
                        below (Admin) to enable persistent XFCE4 + TigerVNC.
                      </>
                    ) : (
                      <>
                        Runs genuine XFCE4, Firefox ESR, XFCE Terminal, Thunar, and Kali tools inside{' '}
                        <code className="text-sky-300">/opt/awm-kali/rootfs</code> with persistent{' '}
                        <code className="text-sky-300">/home/awmkali</code> and{' '}
                        <code className="text-sky-300">/workspace</code>.
                      </>
                    )}
                  </p>
                </div>
                <div className="flex flex-wrap items-center justify-center gap-2">
                  {desktop?.status === 'rootfs_missing' ? (
                    <button
                      onClick={handleBootstrapKali}
                      disabled={busy}
                      className="min-h-[44px] px-4 py-2 bg-amber-700 hover:bg-amber-600 disabled:opacity-50 text-white text-xs font-medium rounded flex items-center gap-2 whitespace-nowrap"
                    >
                      <Wrench className="w-4 h-4" />{' '}
                      {busy ? 'Bootstrapping Official Kali Linux...' : 'Bootstrap Official Kali Linux + XFCE4'}
                    </button>
                  ) : desktop?.vncRunning ? (
                    <button
                      onClick={connectViewer}
                      disabled={busy}
                      className="min-h-[44px] px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded flex items-center gap-2 whitespace-nowrap"
                    >
                      <PlugZap className="w-4 h-4" /> Attach Browser Display
                    </button>
                  ) : (
                    <button
                      onClick={() => handleLifecycle('start')}
                      disabled={busy}
                      className="min-h-[44px] px-4 py-2 bg-emerald-700 hover:bg-emerald-600 text-white text-xs font-medium rounded flex items-center gap-2 whitespace-nowrap"
                    >
                      <Play className="w-4 h-4" /> Start Kali XFCE Desktop
                    </button>
                  )}
                </div>
              </div>
            )}
          </div>

          {/* Mouse-Free Tablet & Touch Input Bar */}
          {touchBarOpen && (
            <div className="border-t border-slate-800 bg-[#0c1322] p-3 space-y-2.5 text-xs">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-[11px] font-mono text-slate-400 mr-1 flex items-center gap-1">
                  <Keyboard className="w-3.5 h-3.5 text-sky-400" /> Modifiers:
                </span>
                {(
                  [
                    { key: 'ctrl', label: 'Ctrl' },
                    { key: 'alt', label: 'Alt' },
                    { key: 'shift', label: 'Shift' },
                    { key: 'superKey', label: 'Super' },
                  ] as const
                ).map((m) => (
                  <button
                    key={m.key}
                    onClick={() => toggleStickyMod(m.key)}
                    className={`min-h-[40px] px-3 rounded border font-mono whitespace-nowrap shrink-0 ${
                      stickyMods[m.key]
                        ? 'bg-sky-600 border-sky-400 text-white font-semibold'
                        : 'bg-[#070b14] border-slate-700 text-slate-300'
                    }`}
                  >
                    {m.label}
                  </button>
                ))}

                <button
                  onClick={() => sendRfbSingleKey(X11_KEYSYMS.Escape.keysym, X11_KEYSYMS.Escape.code)}
                  className="min-h-[40px] px-2.5 bg-[#070b14] border border-slate-700 rounded font-mono text-slate-200 whitespace-nowrap"
                >
                  Esc
                </button>
                <button
                  onClick={() => sendRfbSingleKey(X11_KEYSYMS.Tab.keysym, X11_KEYSYMS.Tab.code)}
                  className="min-h-[40px] px-2.5 bg-[#070b14] border border-slate-700 rounded font-mono text-slate-200 whitespace-nowrap"
                >
                  Tab
                </button>
                <button
                  onClick={() => sendRfbSingleKey(X11_KEYSYMS.Return.keysym, X11_KEYSYMS.Return.code)}
                  className="min-h-[40px] px-2.5 bg-[#070b14] border border-slate-700 rounded font-mono text-slate-200 whitespace-nowrap"
                >
                  Enter
                </button>
                <button
                  onClick={() => sendRfbSingleKey(X11_KEYSYMS.BackSpace.keysym, X11_KEYSYMS.BackSpace.code)}
                  className="min-h-[40px] px-2.5 bg-[#070b14] border border-slate-700 rounded font-mono text-slate-200 whitespace-nowrap"
                >
                  Bksp
                </button>

                <div className="flex items-center gap-1 ml-auto flex-wrap">
                  <button
                    onClick={() => sendX11KeySequence('ctrl+alt+t')}
                    className="min-h-[40px] px-2.5 bg-[#070b14] hover:bg-[#111a2e] border border-slate-700 rounded text-sky-300 flex items-center gap-1 whitespace-nowrap"
                  >
                    <TerminalIcon className="w-3.5 h-3.5" /> New Terminal
                  </button>
                  {[
                    ['ctrl+c', 'Ctrl+C'],
                    ['ctrl+v', 'Ctrl+V'],
                    ['ctrl+x', 'Ctrl+X'],
                    ['ctrl+a', 'Ctrl+A'],
                    ['ctrl+s', 'Ctrl+S'],
                    ['ctrl+f', 'Ctrl+F'],
                    ['ctrl+p', 'Ctrl+P'],
                    ['ctrl+z', 'Ctrl+Z'],
                    ['alt+Tab', 'Alt+Tab'],
                    ['alt+F4', 'Alt+F4'],
                    ['Super_L', 'Super'],
                  ].map(([seq, label]) => (
                    <button
                      key={seq}
                      onClick={() => sendX11KeySequence(seq)}
                      className="min-h-[40px] px-2.5 bg-[#070b14] hover:bg-[#111a2e] border border-slate-700 rounded font-mono text-slate-200 whitespace-nowrap"
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>
              <div className="text-[10px] font-mono text-slate-500">
                Note: Browser-reserved combos like Ctrl+W, Ctrl+T, and OS Alt+Tab require Fullscreen Keyboard Lock (in supported browsers) or clicking the X11 shortcut buttons above.
              </div>

              {/* Navigation Arrows + Soft Text Injector + Touch Trackpad */}
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-2.5 items-center">
                <div className="lg:col-span-4 flex items-center gap-1 flex-wrap">
                  <button
                    onClick={() => sendRfbSingleKey(X11_KEYSYMS.Left.keysym, X11_KEYSYMS.Left.code)}
                    className="min-h-[44px] min-w-[44px] bg-[#070b14] border border-slate-700 rounded flex items-center justify-center text-slate-200"
                    aria-label="Arrow Left"
                  >
                    <ArrowLeft className="w-4 h-4" />
                  </button>
                  <button
                    onClick={() => sendRfbSingleKey(X11_KEYSYMS.Up.keysym, X11_KEYSYMS.Up.code)}
                    className="min-h-[44px] min-w-[44px] bg-[#070b14] border border-slate-700 rounded flex items-center justify-center text-slate-200"
                    aria-label="Arrow Up"
                  >
                    <ArrowUp className="w-4 h-4" />
                  </button>
                  <button
                    onClick={() => sendRfbSingleKey(X11_KEYSYMS.Down.keysym, X11_KEYSYMS.Down.code)}
                    className="min-h-[44px] min-w-[44px] bg-[#070b14] border border-slate-700 rounded flex items-center justify-center text-slate-200"
                    aria-label="Arrow Down"
                  >
                    <ArrowDown className="w-4 h-4" />
                  </button>
                  <button
                    onClick={() => sendRfbSingleKey(X11_KEYSYMS.Right.keysym, X11_KEYSYMS.Right.code)}
                    className="min-h-[44px] min-w-[44px] bg-[#070b14] border border-slate-700 rounded flex items-center justify-center text-slate-200"
                    aria-label="Arrow Right"
                  >
                    <ArrowRight className="w-4 h-4" />
                  </button>
                  <select
                    defaultValue=""
                    onChange={(e) => {
                      if (e.target.value) {
                        void sendX11KeySequence(e.target.value);
                        e.target.value = '';
                      }
                    }}
                    aria-label="Send Function Key"
                    className="min-h-[44px] px-2 bg-[#070b14] border border-slate-700 rounded font-mono text-slate-200"
                  >
                    <option value="">F1–F12...</option>
                    {['F1', 'F2', 'F3', 'F4', 'F5', 'F6', 'F7', 'F8', 'F9', 'F10', 'F11', 'F12'].map((fk) => (
                      <option key={fk} value={fk}>
                        {fk}
                      </option>
                    ))}
                  </select>
                </div>

                <form onSubmit={sendSoftKeyboardText} className="lg:col-span-4 flex items-center gap-1.5">
                  <input
                    value={softText}
                    onChange={(e) => setSoftText(e.target.value)}
                    placeholder="Tablet soft-keyboard text..."
                    className="flex-1 min-h-[44px] px-3 bg-[#070b14] border border-slate-700 rounded text-slate-200 font-mono"
                  />
                  <button
                    type="submit"
                    className="min-h-[44px] px-3 bg-sky-600 hover:bg-sky-500 text-white rounded flex items-center gap-1 whitespace-nowrap shrink-0"
                  >
                    <Send className="w-3.5 h-3.5" /> Type
                  </button>
                </form>

                <div className="lg:col-span-4 flex items-center gap-1.5 flex-wrap justify-end">
                  <div
                    onPointerDown={(e) => {
                      lastTouchPosRef.current = { x: e.clientX, y: e.clientY };
                    }}
                    onPointerMove={(e) => {
                      if (!lastTouchPosRef.current || e.buttons === 0) return;
                      const dx = e.clientX - lastTouchPosRef.current.x;
                      const dy = e.clientY - lastTouchPosRef.current.y;
                      lastTouchPosRef.current = { x: e.clientX, y: e.clientY };
                      const nextX = Math.max(0.01, Math.min(0.99, virtualPointer.normX + dx / 500));
                      const nextY = Math.max(0.01, Math.min(0.99, virtualPointer.normY + dy / 350));
                      setVirtualPointer({ normX: nextX, normY: nextY });
                      dispatchCanvasPointer('mousemove', { normX: nextX, normY: nextY });
                    }}
                    onPointerUp={() => {
                      lastTouchPosRef.current = null;
                    }}
                    className="min-h-[44px] px-3 flex-1 min-w-[120px] bg-[#070b14] border border-sky-500/40 rounded flex items-center justify-center gap-1.5 text-[11px] text-sky-300 select-none touch-none cursor-crosshair"
                    title="Drag finger or pointer here to move X11 cursor without a mouse"
                  >
                    <MousePointerClick className="w-3.5 h-3.5 shrink-0" /> Touch Trackpad
                  </div>
                  <button
                    onClick={() => triggerSyntheticClick(0, false)}
                    className="min-h-[44px] px-2.5 bg-[#070b14] border border-slate-700 rounded text-slate-200 whitespace-nowrap"
                  >
                    Left
                  </button>
                  <button
                    onClick={() => triggerSyntheticClick(0, true)}
                    className="min-h-[44px] px-2.5 bg-[#070b14] border border-slate-700 rounded text-slate-200 whitespace-nowrap"
                  >
                    2x
                  </button>
                  <button
                    onClick={() => triggerSyntheticClick(2, false)}
                    className="min-h-[44px] px-2.5 bg-[#070b14] border border-slate-700 rounded text-slate-200 whitespace-nowrap"
                  >
                    Right
                  </button>
                  <button
                    onClick={toggleDragLock}
                    className={`min-h-[44px] px-2.5 border rounded whitespace-nowrap ${
                      dragLocked
                        ? 'bg-amber-600 border-amber-400 text-white'
                        : 'bg-[#070b14] border-slate-700 text-slate-200'
                    }`}
                  >
                    {dragLocked ? 'Drag ON' : 'Drag'}
                  </button>
                  <button
                    onClick={() => dispatchCanvasPointer('wheel', { deltaY: -120 })}
                    className="min-h-[44px] px-2 bg-[#070b14] border border-slate-700 rounded text-slate-200"
                    title="Scroll Up"
                  >
                    ↑
                  </button>
                  <button
                    onClick={() => dispatchCanvasPointer('wheel', { deltaY: 120 })}
                    className="min-h-[44px] px-2 bg-[#070b14] border border-slate-700 rounded text-slate-200"
                    title="Scroll Down"
                  >
                    ↓
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>

        {/* Right Functional Drawer */}
        {activeDrawer && (
          <div className="xl:col-span-4 bg-[#0c1322] border border-slate-800 rounded-lg p-4 space-y-3 text-xs">
            {activeDrawer === 'apps' && (
              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-white flex items-center gap-1.5">
                    <Wrench className="w-4 h-4 text-sky-400" /> Kali GUI &amp; Security Launcher
                  </span>
                  <span className="font-mono text-[11px] text-slate-400">
                    {apps.filter((a) => a.status === 'Installed').length}/{apps.length} ready
                  </span>
                </div>
                <div className="space-y-1.5 max-h-[540px] overflow-y-auto pr-1">
                  {apps.map((app) => (
                    <div
                      key={app.id}
                      className="p-2.5 bg-[#070b14] border border-slate-800 rounded flex items-center justify-between gap-2"
                    >
                      <div className="min-w-0">
                        <div className="font-medium text-slate-200 truncate">{app.name}</div>
                        <div className="text-[11px] text-slate-400 truncate">{app.description}</div>
                        <div className="font-mono text-[10px] mt-0.5 text-slate-500">
                          {app.category} ·{' '}
                          <span className={app.status === 'Installed' ? 'text-emerald-400' : 'text-amber-300'}>
                            {app.status}
                          </span>
                        </div>
                      </div>
                      <div className="shrink-0">
                        {app.status === 'Installed' ? (
                          <button
                            onClick={() => handleLaunchApp(app)}
                            className="min-h-[36px] px-2.5 py-1 bg-sky-600 hover:bg-sky-500 text-white rounded whitespace-nowrap"
                          >
                            Launch
                          </button>
                        ) : app.installable && app.packageName ? (
                          <button
                            onClick={() => handleInstallApp(app.packageName!)}
                            disabled={Boolean(installingPkg)}
                            className="min-h-[36px] px-2.5 py-1 bg-[#111a2e] hover:bg-sky-700 border border-slate-700 text-slate-200 rounded whitespace-nowrap disabled:opacity-50"
                          >
                            {installingPkg === app.packageName ? 'Installing...' : 'Install'}
                          </button>
                        ) : (
                          <span className="text-[10px] font-mono text-slate-500">{app.status}</span>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {activeDrawer === 'clipboard' && (
              <div className="space-y-3">
                <div className="font-semibold text-white flex items-center gap-1.5">
                  <Clipboard className="w-4 h-4 text-sky-400" /> Bidirectional X11 Clipboard Sync
                </div>
                <p className="text-slate-400">
                  Reads and writes Kali X11 <code className="text-sky-300">CLIPBOARD</code> via <code className="text-sky-300">xclip</code> + noVNC paste stream.
                </p>
                <textarea
                  rows={8}
                  value={clipboardText}
                  onChange={(e) => setClipboardText(e.target.value)}
                  placeholder="Paste text to copy into Kali desktop, or pull from Kali X11 clipboard..."
                  className="w-full p-2.5 bg-[#070b14] border border-slate-800 rounded font-mono text-slate-200"
                />
                <div className="flex flex-wrap gap-2">
                  <button
                    onClick={pullClipboard}
                    disabled={!desktop?.vncRunning}
                    className="min-h-[40px] flex-1 px-3 py-1.5 bg-[#070b14] hover:bg-[#111a2e] border border-slate-700 text-slate-200 rounded whitespace-nowrap disabled:opacity-50"
                  >
                    Pull from Kali X11
                  </button>
                  <button
                    onClick={pushClipboard}
                    disabled={!desktop?.vncRunning}
                    className="min-h-[40px] flex-1 px-3 py-1.5 bg-sky-600 hover:bg-sky-500 text-white rounded whitespace-nowrap disabled:opacity-50"
                  >
                    Push to Kali X11
                  </button>
                </div>
              </div>
            )}

            {activeDrawer === 'files' && (
              <div className="space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-white flex items-center gap-1.5">
                    <FolderOpen className="w-4 h-4 text-sky-400" /> Confined Kali File Transfer
                  </span>
                  <div className="flex gap-1">
                    <button
                      onClick={() => {
                        setFileScope('home');
                        setFilePath('');
                      }}
                      className={`px-2 py-1 rounded font-mono text-[11px] ${
                        fileScope === 'home' ? 'bg-sky-600 text-white' : 'bg-[#070b14] text-slate-400 border border-slate-800'
                      }`}
                    >
                      /home/awmkali
                    </button>
                    <button
                      onClick={() => {
                        setFileScope('workspace');
                        setFilePath('');
                      }}
                      className={`px-2 py-1 rounded font-mono text-[11px] ${
                        fileScope === 'workspace' ? 'bg-sky-600 text-white' : 'bg-[#070b14] text-slate-400 border border-slate-800'
                      }`}
                    >
                      /workspace
                    </button>
                  </div>
                </div>

                <div className="flex items-center justify-between gap-2 bg-[#070b14] border border-slate-800 rounded p-2 font-mono text-[11px]">
                  <span className="text-sky-300 truncate">
                    {rootLabel}
                    {filePath ? `/${filePath}` : ''}
                  </span>
                  <div className="flex items-center gap-1.5 shrink-0">
                    {filePath && (
                      <button
                        onClick={() => setFilePath(filePath.split('/').slice(0, -1).join('/'))}
                        className="px-2 py-0.5 bg-[#111a2e] border border-slate-700 rounded text-slate-200"
                      >
                        Up
                      </button>
                    )}
                    <input
                      ref={fileInputRef}
                      type="file"
                      className="hidden"
                      onChange={(e) => void handleUploadFile(e.target.files?.[0])}
                    />
                    <button
                      onClick={() => fileInputRef.current?.click()}
                      className="px-2 py-0.5 bg-sky-600 hover:bg-sky-500 text-white rounded flex items-center gap-1"
                    >
                      <Upload className="w-3 h-3" /> Upload
                    </button>
                  </div>
                </div>

                <div className="max-h-[380px] overflow-y-auto divide-y divide-slate-800/70 border border-slate-800 rounded bg-[#070b14]">
                  {files.length === 0 ? (
                    <div className="p-4 text-center text-slate-500">Directory empty.</div>
                  ) : (
                    files.map((entry) => (
                      <div key={entry.relPath} className="p-2 flex items-center justify-between gap-2 hover:bg-[#111a2e]">
                        <button
                          onClick={() => {
                            if (entry.type === 'dir') setFilePath(entry.relPath);
                          }}
                          className="text-left min-w-0 flex-1 font-mono truncate text-slate-200"
                        >
                          {entry.type === 'dir' ? `[DIR] ${entry.name}` : entry.name}
                        </button>
                        {entry.type === 'file' && (
                          <button
                            onClick={() => handleDownloadFile(entry)}
                            className="px-2 py-1 bg-[#0c1322] border border-slate-700 rounded text-[11px] text-sky-300 flex items-center gap-1 shrink-0"
                          >
                            <Download className="w-3 h-3" /> {Math.max(1, Math.round(entry.size / 1024))} KB
                          </button>
                        )}
                      </div>
                    ))
                  )}
                </div>
              </div>
            )}

            {activeDrawer === 'telemetry' && (
              <div className="space-y-3 font-mono text-[11px]">
                <div className="font-sans font-semibold text-white text-xs flex items-center gap-1.5">
                  <Activity className="w-4 h-4 text-sky-400" /> Dynamic Container &amp; Desktop Telemetry
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <div className="p-2 bg-[#070b14] border border-slate-800 rounded">
                    <div className="text-slate-500 text-[10px]">DISPLAY / VNC</div>
                    <div className="text-sky-300">
                      {desktop?.display || ':1'} · 127.0.0.1:{desktop?.vncPort || 5901}
                    </div>
                  </div>
                  <div className="p-2 bg-[#070b14] border border-slate-800 rounded">
                    <div className="text-slate-500 text-[10px]">RESOLUTION / PID</div>
                    <div className="text-slate-200 tabular-nums">
                      {desktop?.resolution || '1280x800'} · {desktop?.pid ?? '—'}
                    </div>
                  </div>
                  <div className="p-2 bg-[#070b14] border border-slate-800 rounded">
                    <div className="text-slate-500 text-[10px]">FREE / CEILING RAM</div>
                    <div className="text-slate-200 tabular-nums">
                      {hostResources?.effectiveMemFreeMb ?? 0} / {hostResources?.effectiveMemLimitMb ?? 0} MB
                    </div>
                  </div>
                  <div className="p-2 bg-[#070b14] border border-slate-800 rounded">
                    <div className="text-slate-500 text-[10px]">DISK FREE</div>
                    <div className="text-slate-200 tabular-nums">
                      {hostResources?.diskFreeGb ?? 0} / {hostResources?.diskTotalGb ?? 0} GB
                    </div>
                  </div>
                  <div className="p-2 bg-[#070b14] border border-slate-800 rounded">
                    <div className="text-slate-500 text-[10px]">KALI UID 10001 PIDS</div>
                    <div className="text-emerald-300 tabular-nums">{hostResources?.kaliProcessCount ?? 0} procs</div>
                  </div>
                  <div className="p-2 bg-[#070b14] border border-slate-800 rounded">
                    <div className="text-slate-500 text-[10px]">PRESSURE</div>
                    <div className="text-slate-200 uppercase">{hostResources?.memoryPressure || 'normal'}</div>
                  </div>
                </div>
                <div className="p-2.5 bg-[#070b14] border border-slate-800 rounded space-y-1 text-slate-400">
                  <div>Persistent Home: {desktop?.homeDir || './data/kali-home'}</div>
                  <div>Workspaces: {desktop?.workspaceDir || './data/workspaces'}</div>
                  <div>VNC Auth: Loopback VncAuth + single-use WS ticket</div>
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
