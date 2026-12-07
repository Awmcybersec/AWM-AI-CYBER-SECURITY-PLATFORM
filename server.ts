import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import next from 'next';
import { WebSocketServer, WebSocket } from 'ws';
import {
  consumeDesktopWsTicket,
  getActiveDesktopVncPassword,
  isAllowedWsOrigin,
  touchActiveDesktopSession,
} from './lib/runtime/desktop-ws-auth.ts';

const dev = process.env.NODE_ENV !== 'production';
const hostname = process.env.HOSTNAME || '0.0.0.0';
const nginxPort = process.env.NGINX_PORT || '8080';
const resolvedPortStr =
  process.env.AWM_PORT ||
  (process.env.PORT && process.env.PORT !== nginxPort ? process.env.PORT : undefined) ||
  process.env.DEFAULT_APP_PORT ||
  '3000';
const port = Number(resolvedPortStr);

type DesCipherFactory = {
  importKey: (
    key: number[],
    alg: { name: string },
    extractable: boolean,
    usages: string[]
  ) => { encrypt: (alg: { name: string }, data: Uint8Array) => Uint8Array | null };
};

let cachedDesCipher: DesCipherFactory | null = null;
async function getDesCipher(): Promise<DesCipherFactory> {
  if (cachedDesCipher) return cachedDesCipher;
  const desUrl = pathToFileURL(
    path.resolve(process.cwd(), 'node_modules/@novnc/novnc/core/crypto/des.js')
  ).href;
  const mod = (await import(desUrl)) as { DESECBCipher: DesCipherFactory };
  cachedDesCipher = mod.DESECBCipher;
  return cachedDesCipher;
}

async function computeVncAuthResponse(password: string, challenge: Buffer): Promise<Buffer> {
  const DESECBCipher = await getDesCipher();
  const keyBytes = password.split('').map((ch) => ch.charCodeAt(0));
  const key = DESECBCipher.importKey(keyBytes, { name: 'DES-ECB' }, false, ['encrypt']);
  const encrypted = key.encrypt({ name: 'DES-ECB' }, new Uint8Array(challenge));
  if (!encrypted) throw new Error('DES challenge encryption failed');
  return Buffer.from(encrypted);
}

const app = next({ dev, hostname, port });
const handle = app.getRequestHandler();

async function bootstrapServer() {
  let prepared = false;
  let prepareError: unknown = null;
  const preparePromise = app
    .prepare()
    .then(() => {
      prepared = true;
    })
    .catch((err) => {
      prepareError = err;
      console.error('[AWM Server] Next.js prepare failed:', err);
      process.exit(1);
    });

  const wss = new WebSocketServer({ noServer: true, maxPayload: 16 * 1024 * 1024 });

  const server = http.createServer(async (req, res) => {
    if (!prepared && req.url?.split('?')[0] === '/api/health') {
      res.writeHead(200, {
        'Content-Type': 'application/json',
        'Cache-Control': 'no-store, max-age=0',
      });
      res.end(
        JSON.stringify({
          ok: true,
          status: 'starting',
          service: 'awm-cyber-platform',
          timestamp: new Date().toISOString(),
        })
      );
      return;
    }
    if (!prepared) {
      await preparePromise;
      if (prepareError) {
        res.writeHead(500);
        res.end('Server initialization error');
        return;
      }
    }
    handle(req, res);
  });

  server.on('upgrade', async (req, socket, head) => {
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(req.url || '/', `http://${req.headers.host || '127.0.0.1'}`);
    } catch {
      socket.write('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
      socket.destroy();
      return;
    }

    if (parsedUrl.pathname !== '/api/kali/desktop/ws') {
      if (!prepared) await preparePromise;
      const nextUpgradeHandler = app.getUpgradeHandler();
      nextUpgradeHandler(req, socket, head);
      return;
    }

    const origin = typeof req.headers.origin === 'string' ? req.headers.origin : undefined;
    const host = typeof req.headers.host === 'string' ? req.headers.host : undefined;
    const forwardedHost =
      typeof req.headers['x-forwarded-host'] === 'string' ? req.headers['x-forwarded-host'] : undefined;

    if (!isAllowedWsOrigin(origin, host, forwardedHost)) {
      socket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
      socket.destroy();
      return;
    }

    const ticket = parsedUrl.searchParams.get('ticket') || '';
    const auth = consumeDesktopWsTicket(ticket);
    if (!auth.ok) {
      socket.write('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n');
      socket.destroy();
      return;
    }

    wss.handleUpgrade(req, socket, head, (ws) => {
      bridgeVncWebSocket(ws, auth.vncPort, auth.display);
    });
  });

  if (!dev) {
    await preparePromise;
  }

  await new Promise<void>((resolve) => {
    server.listen(port, hostname, () => {
      console.log(`[AWM Server] Listening on http://${hostname}:${port} (dev=${dev}) with Kali Desktop WS bridge`);
      resolve();
    });
  });

  await preparePromise;
  // Trigger Cyber Protection 24/7 monitor daemon inside Next.js runtime (where @/ path aliases & SQLite init resolve cleanly)
  const localLoopUrl = `http://127.0.0.1:${port}/api/health?boot_cp_worker=1`;
  fetch(localLoopUrl).catch(() => {});
  console.log(`[AWM Server] Next.js routes ready on http://${hostname}:${port} with Cyber Protection monitor daemon`);
}

function bridgeVncWebSocket(ws: WebSocket, vncPort: number, display: string) {
  const vncPassword = getActiveDesktopVncPassword();
  const vncSock = net.createConnection({ host: '127.0.0.1', port: vncPort });

  let vncStage: 'version' | 'sec_types' | 'vnc_challenge' | 'sec_result' | 'pipe' = 'version';
  let wsStage: 'wait_version' | 'wait_sec_type' | 'wait_vnc_ready' | 'pipe' = 'wait_version';
  let vncBuf = Buffer.alloc(0);
  let wsBuf = Buffer.alloc(0);
  let pendingClientPipeData: Buffer[] = [];
  let pendingServerPipeData: Buffer[] = [];
  let closed = false;

  const cleanup = (code = 1000, reason = 'Session closed') => {
    if (closed) return;
    closed = true;
    clearInterval(touchInterval);
    if (!vncSock.destroyed) vncSock.destroy();
    if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
      try {
        ws.close(code, reason);
      } catch {
        // ignore
      }
    }
  };

  const touchInterval = setInterval(() => {
    touchActiveDesktopSession(display);
  }, 15_000);
  if (typeof touchInterval.unref === 'function') touchInterval.unref();
  touchActiveDesktopSession(display);

  const maybeEnterFullPipe = () => {
    if (vncStage === 'pipe' && wsStage === 'pipe') {
      if (pendingServerPipeData.length > 0) {
        const merged = Buffer.concat(pendingServerPipeData);
        pendingServerPipeData = [];
        if (ws.readyState === WebSocket.OPEN && merged.length > 0) {
          ws.send(merged);
        }
      }
      if (pendingClientPipeData.length > 0) {
        const merged = Buffer.concat(pendingClientPipeData);
        pendingClientPipeData = [];
        if (!vncSock.destroyed && merged.length > 0) {
          vncSock.write(merged);
        }
      }
    }
  };

  const processVncIncoming = async () => {
    while (!closed) {
      if (vncStage === 'version') {
        if (vncBuf.length < 12) return;
        const banner = vncBuf.subarray(0, 12);
        vncBuf = vncBuf.subarray(12);
        vncSock.write(Buffer.from('RFB 003.008\n', 'ascii'));
        if (ws.readyState === WebSocket.OPEN) {
          ws.send(banner);
        }
        vncStage = 'sec_types';
        continue;
      }

      if (vncStage === 'sec_types') {
        if (vncBuf.length < 1) return;
        const count = vncBuf[0];
        if (count === 0) {
          cleanup(1011, 'VNC backend rejected connection');
          return;
        }
        if (vncBuf.length < 1 + count) return;
        const types = Array.from(vncBuf.subarray(1, 1 + count));
        vncBuf = vncBuf.subarray(1 + count);

        if (types.includes(2) && vncPassword) {
          vncSock.write(Buffer.from([2]));
          vncStage = 'vnc_challenge';
        } else if (types.includes(1)) {
          vncSock.write(Buffer.from([1]));
          vncStage = 'sec_result';
        } else {
          cleanup(1011, 'Unsupported VNC security types');
          return;
        }
        continue;
      }

      if (vncStage === 'vnc_challenge') {
        if (vncBuf.length < 16) return;
        const challenge = Buffer.from(vncBuf.subarray(0, 16));
        vncBuf = vncBuf.subarray(16);
        try {
          const response = await computeVncAuthResponse(vncPassword || '', challenge);
          vncSock.write(response);
          vncStage = 'sec_result';
        } catch {
          cleanup(1011, 'VncAuth challenge error');
          return;
        }
        continue;
      }

      if (vncStage === 'sec_result') {
        if (vncBuf.length < 4) return;
        const status = vncBuf.readUInt32BE(0);
        vncBuf = vncBuf.subarray(4);
        if (status !== 0) {
          cleanup(1011, 'VncAuth rejected by TigerVNC');
          return;
        }
        vncStage = 'pipe';
        if (vncBuf.length > 0) {
          pendingServerPipeData.push(vncBuf);
          vncBuf = Buffer.alloc(0);
        }
        if (wsStage === 'wait_vnc_ready') {
          if (ws.readyState === WebSocket.OPEN) {
            ws.send(Buffer.from([0, 0, 0, 0]));
          }
          wsStage = 'pipe';
        }
        maybeEnterFullPipe();
        return;
      }

      if (vncStage === 'pipe') {
        if (vncBuf.length > 0) {
          if (wsStage === 'pipe' && ws.readyState === WebSocket.OPEN) {
            ws.send(vncBuf);
          } else {
            pendingServerPipeData.push(vncBuf);
          }
          vncBuf = Buffer.alloc(0);
        }
        return;
      }
    }
  };

  vncSock.on('data', (chunk: Buffer) => {
    if (vncStage === 'pipe' && wsStage === 'pipe') {
      if (ws.readyState === WebSocket.OPEN) ws.send(chunk);
      return;
    }
    vncBuf = Buffer.concat([vncBuf, chunk]);
    void processVncIncoming();
  });

  ws.on('message', (raw) => {
    const chunk = Buffer.isBuffer(raw)
      ? raw
      : Array.isArray(raw)
        ? Buffer.concat(raw)
        : Buffer.from(raw);

    if (vncStage === 'pipe' && wsStage === 'pipe') {
      if (!vncSock.destroyed) vncSock.write(chunk);
      return;
    }

    wsBuf = Buffer.concat([wsBuf, chunk]);
    while (!closed && wsBuf.length > 0) {
      if (wsStage === 'wait_version') {
        if (wsBuf.length < 12) break;
        wsBuf = wsBuf.subarray(12);
        if (ws.readyState === WebSocket.OPEN) {
          ws.send(Buffer.from([1, 1])); // 1 security type: None (WS already authenticated by ticket)
        }
        wsStage = 'wait_sec_type';
        continue;
      }

      if (wsStage === 'wait_sec_type') {
        if (wsBuf.length < 1) break;
        const chosen = wsBuf[0];
        wsBuf = wsBuf.subarray(1);
        if (chosen !== 1) {
          cleanup(1002, 'Unsupported RFB security type requested');
          return;
        }
        if (vncStage === 'pipe') {
          if (ws.readyState === WebSocket.OPEN) {
            ws.send(Buffer.from([0, 0, 0, 0]));
          }
          wsStage = 'pipe';
          if (wsBuf.length > 0) {
            pendingClientPipeData.push(wsBuf);
            wsBuf = Buffer.alloc(0);
          }
          maybeEnterFullPipe();
        } else {
          wsStage = 'wait_vnc_ready';
          if (wsBuf.length > 0) {
            pendingClientPipeData.push(wsBuf);
            wsBuf = Buffer.alloc(0);
          }
        }
        break;
      }

      if (wsStage === 'wait_vnc_ready') {
        pendingClientPipeData.push(wsBuf);
        wsBuf = Buffer.alloc(0);
        break;
      }

      if (wsStage === 'pipe') {
        if (!vncSock.destroyed) vncSock.write(wsBuf);
        wsBuf = Buffer.alloc(0);
        break;
      }
    }
  });

  vncSock.on('error', () => cleanup(1011, 'VNC backend connection error'));
  vncSock.on('close', () => cleanup(1000, 'VNC backend closed'));
  ws.on('error', () => cleanup(1011, 'WebSocket error'));
  ws.on('close', () => cleanup(1000, 'Viewer disconnected'));
}

bootstrapServer().catch((err) => {
  console.error('[AWM Server] Fatal startup failure:', err);
  process.exit(1);
});
