'use client';

import React, { useEffect, useRef } from 'react';
import RFB from '@novnc/novnc';

export type VncConnectionState = 'disconnected' | 'connecting' | 'connected' | 'error';

export interface NoVncCanvasStageProps {
  wsUrl: string | null;
  connectNonce: number;
  displayLabel: string;
  resolutionLabel: string;
  fitToScreen: boolean;
  onRfbChange: (rfb: RFB | null) => void;
  onStateChange: (state: VncConnectionState, detail: string) => void;
  onClipboard: (text: string) => void;
  onHostElement: (el: HTMLDivElement | null) => void;
}

export default function NoVncCanvasStage({
  wsUrl,
  connectNonce,
  displayLabel,
  resolutionLabel,
  fitToScreen,
  onRfbChange,
  onStateChange,
  onClipboard,
  onHostElement,
}: NoVncCanvasStageProps) {
  const hostRef = useRef<HTMLDivElement | null>(null);
  const rfbRef = useRef<RFB | null>(null);
  const fitRef = useRef(fitToScreen);
  const callbacksRef = useRef({ onRfbChange, onStateChange, onClipboard });

  useEffect(() => {
    callbacksRef.current = { onRfbChange, onStateChange, onClipboard };
  }, [onRfbChange, onStateChange, onClipboard]);

  useEffect(() => {
    fitRef.current = fitToScreen;
    if (rfbRef.current) {
      rfbRef.current.scaleViewport = fitToScreen;
    }
  }, [fitToScreen]);

  useEffect(() => {
    onHostElement(hostRef.current);
    return () => {
      onHostElement(null);
    };
  }, [onHostElement]);

  useEffect(() => {
    const container = hostRef.current;
    if (!wsUrl || !container) {
      if (rfbRef.current) {
        try {
          rfbRef.current.disconnect();
        } catch {
          // ignore
        }
        rfbRef.current = null;
        callbacksRef.current.onRfbChange(null);
      }
      return;
    }

    let disposed = false;
    container.innerHTML = '';

    let rfb: RFB;
    try {
      rfb = new RFB(container, wsUrl, { shared: true });
      rfb.scaleViewport = fitRef.current;
      rfb.resizeSession = false;
      rfb.showDotCursor = true;
      rfb.focusOnClick = true;
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to initialize noVNC RFB client';
      callbacksRef.current.onStateChange('error', msg);
      callbacksRef.current.onRfbChange(null);
      return;
    }

    const handleConnect = () => {
      if (disposed) return;
      callbacksRef.current.onStateChange('connected', `Connected · ${displayLabel} (${resolutionLabel})`);
      try {
        rfb.focus();
      } catch {
        // ignore
      }
    };

    const handleDisconnect = (evt: Event) => {
      if (disposed) return;
      const detail = (evt as CustomEvent<{ clean?: boolean }>).detail;
      const clean = detail?.clean !== false;
      callbacksRef.current.onStateChange(
        clean ? 'disconnected' : 'error',
        clean
          ? 'Viewer disconnected (Kali session remains persistent).'
          : 'VNC stream interrupted. Click Reconnect Viewer to reattach.'
      );
      if (rfbRef.current === rfb) {
        rfbRef.current = null;
        callbacksRef.current.onRfbChange(null);
      }
    };

    const handleClipboard = (evt: Event) => {
      if (disposed) return;
      const detail = (evt as CustomEvent<{ text?: string }>).detail;
      if (typeof detail?.text === 'string') {
        callbacksRef.current.onClipboard(detail.text);
      }
    };

    const handleSecurityFailure = (evt: Event) => {
      if (disposed) return;
      const detail = (evt as CustomEvent<{ status?: number; reason?: string }>).detail;
      callbacksRef.current.onStateChange(
        'error',
        detail?.reason ? `VNC security handshake failed: ${detail.reason}` : 'VNC security handshake failed'
      );
    };

    rfb.addEventListener('connect', handleConnect);
    rfb.addEventListener('disconnect', handleDisconnect);
    rfb.addEventListener('clipboard', handleClipboard);
    rfb.addEventListener('securityfailure', handleSecurityFailure);

    rfbRef.current = rfb;
    callbacksRef.current.onRfbChange(rfb);

    return () => {
      disposed = true;
      rfb.removeEventListener('connect', handleConnect);
      rfb.removeEventListener('disconnect', handleDisconnect);
      rfb.removeEventListener('clipboard', handleClipboard);
      rfb.removeEventListener('securityfailure', handleSecurityFailure);
      try {
        rfb.disconnect();
      } catch {
        // ignore
      }
      if (rfbRef.current === rfb) {
        rfbRef.current = null;
      }
      callbacksRef.current.onRfbChange(null);
    };
  }, [wsUrl, connectNonce, displayLabel, resolutionLabel]);

  return <div ref={hostRef} className="w-full h-full flex items-center justify-center" />;
}
