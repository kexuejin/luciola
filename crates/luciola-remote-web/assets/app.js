// crates/luciola-remote-web/assets/app.js
import { WebCodecsViewer, probeHevcSupport } from './viewer.js';
import { HidInputController } from './input.js';
import { RemoteTerminalPanel } from './terminal.js';

const IDB_NAME = 'luciola-remote-auth';
const IDB_KEY = 'browser-ecdsa-p256';

function b64url(buf) {
  return btoa(String.fromCharCode(...new Uint8Array(buf)))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function getOrCreateIdentity() {
  const db = await new Promise((resolve, reject) => {
    const req = indexedDB.open(IDB_NAME, 1);
    req.onupgradeneeded = () => req.result.createObjectStore('keys');
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });

  const existing = await new Promise((resolve) => {
    const tx = db.transaction('keys', 'readonly');
    const r = tx.objectStore('keys').get(IDB_KEY);
    r.onsuccess = () => resolve(r.result || null);
  });
  if (existing) return existing;

  const keyPair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign', 'verify'],
  );
  const pubJwk = await crypto.subtle.exportKey('jwk', keyPair.publicKey);
  const rawPub = await crypto.subtle.exportKey('raw', keyPair.publicKey);
  const keyId = b64url(await crypto.subtle.digest('SHA-256', rawPub)).slice(0, 16);
  const record = { keyPair, pubJwk, keyId };

  await new Promise((resolve, reject) => {
    const tx = db.transaction('keys', 'readwrite');
    tx.objectStore('keys').put(record, IDB_KEY);
    tx.oncomplete = resolve;
    tx.onerror = () => reject(tx.error);
  });
  return record;
}

export async function bootstrapRemoteWeb({
  canvas, imeInput, termContainer, onStatus, onRoleChange, onNotice,
}) {
  const identity = await getOrCreateIdentity();
  const hevcOk = await probeHevcSupport();

  const hashParams = new URLSearchParams(location.hash.replace(/^#/, ''));
  const pairToken = hashParams.get('pair') || hashParams.get('t');
  if (pairToken) history.replaceState(null, '', location.pathname + location.search);

  let authenticated = false;
  let activeRole = 'view_only';
  let activeDisplayId = 0;

  const wsProto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const ws = new WebSocket(`${wsProto}//${location.host}/ws`);
  ws.binaryType = 'arraybuffer';

  const sendJson = (ch, msg) => {
    if (ws.readyState !== WebSocket.OPEN) return;
    if (ch !== 'auth' && !authenticated) return;
    ws.send(JSON.stringify({ ch, msg }));
  };

  const viewer = new WebCodecsViewer(canvas, {
    onRequestKeyframe: (displayId) => sendJson('control', { type: 'request_keyframe', display_id: displayId }),
    onStats: (stats) => onStatus?.(stats),
  });

  const input = new HidInputController(canvas, imeInput, {
    sendHid: (evt) => sendJson('hid', evt),
    getDisplayId: () => activeDisplayId,
    isInteractive: () => authenticated && activeRole === 'interactive',
  });

  const terminal = new RemoteTerminalPanel(termContainer, {
    sendPtyBinary: (buf) => { if (authenticated && ws.readyState === WebSocket.OPEN) ws.send(buf); },
    sendPtyCtrl: (msg) => sendJson('pty_ctrl', msg),
  });

  ws.addEventListener('open', () => {
    if (pairToken) {
      sendJson('auth', {
        type: 'pair_request',
        token: pairToken,
        browser_key_id: identity.keyId,
        browser_pub_jwk: identity.pubJwk,
        user_agent_label: navigator.userAgent.slice(0, 80),
      });
    }
  });

  ws.addEventListener('message', async (ev) => {
    if (ev.data instanceof ArrayBuffer) {
      const tag = new Uint8Array(ev.data, 0, 1)[0];
      if (tag === 0x01) viewer.handleVideoPacket(ev.data);
      else if (tag === 0x02) terminal.handlePtyPacket(ev.data);
      return;
    }

    const { ch, msg } = JSON.parse(ev.data);
    if (ch === 'auth' && msg.type === 'auth_challenge') {
      const sig = await crypto.subtle.sign(
        { name: 'ECDSA', hash: 'SHA-256' },
        identity.keyPair.privateKey,
        new TextEncoder().encode(msg.nonce),
      );
      sendJson('auth', { type: 'auth_response', browser_key_id: identity.keyId, signature: b64url(sig) });
    } else if (ch === 'auth' && msg.type === 'auth_ok') {
      authenticated = true;
      const capabilities = ['remote_screen_v1', 'remote_hid_v1', 'remote_pty_v1'];
      if (hevcOk) capabilities.push('remote_hevc_v1');
      sendJson('control', {
        type: 'hello',
        version: 1,
        device_name: `Browser (${identity.keyId})`,
        capabilities,
        role: 'view_only',
      });
    } else if (ch === 'auth' && msg.type === 'auth_denied') {
      onNotice?.(`认证被拒绝：${msg.reason || '未知原因'}`);
    } else if (ch === 'control' && msg.type === 'hello_ack') {
      activeRole = msg.active_role;
      activeDisplayId = msg.displays?.[0]?.display_id ?? 0;
      onRoleChange?.(activeRole, msg.displays || []);
      onStatus?.({ fps: 0, codec: hevcOk ? 'HEVC' : 'H.264' });
    } else if (ch === 'control' && msg.type === 'set_role') {
      activeRole = msg.role;
      onRoleChange?.(activeRole);
      onNotice?.(activeRole === 'interactive' ? '已切换为交互控制模式' : '已切换为只读模式');
    } else if (ch === 'control' && msg.type === 'error') {
      onNotice?.(`${msg.code}: ${msg.message}`);
    }
  });

  return {
    viewer,
    input,
    terminal,
    selectDisplay: (displayId) => {
      activeDisplayId = displayId;
      sendJson('control', { type: 'request_keyframe', display_id: displayId });
    },
    requestRole: (role) => sendJson('control', { type: 'set_role', role }),
    disconnect: () => {
      sendJson('control', { type: 'disconnect', reason: 'user_closed' });
      ws.close();
      viewer.destroy();
      terminal.destroy();
    },
  };
}
