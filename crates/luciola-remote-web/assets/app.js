// crates/luciola-remote-web/assets/app.js
import { WebCodecsViewer, probeHevcSupport } from './viewer.js';
import { HidInputController } from './input.js';
import { RemoteTerminalPanel } from './terminal.js';

const IDB_NAME = 'luciola-remote-auth';
const IDB_KEY = 'browser-ecdsa-p256';
const RECONNECT_DELAYS_MS = [800, 1600, 3200, 5000, 8000];

function b64url(buf) {
  return btoa(String.fromCharCode(...new Uint8Array(buf)))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function openAuthDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(IDB_NAME, 1);
    req.onupgradeneeded = () => {
      if (!req.result.objectStoreNames?.contains?.('keys')) {
        req.result.createObjectStore('keys');
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function getOrCreateIdentity(forceReset = false) {
  const db = await openAuthDb();
  if (!forceReset) {
    const existing = await new Promise((resolve) => {
      const tx = db.transaction('keys', 'readonly');
      const r = tx.objectStore('keys').get(IDB_KEY);
      r.onsuccess = () => resolve(r.result || null);
      r.onerror = () => resolve(null);
    });
    if (existing) return existing;
  }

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

/** Extract a pairing token from either a raw token string or a full `#pair=` / `?pair=` URL. */
export function extractPairToken(raw) {
  const s = (raw || '').trim();
  if (!s) return '';
  const hashIdx = s.indexOf('#');
  if (hashIdx >= 0) {
    const hp = new URLSearchParams(s.slice(hashIdx + 1));
    const tok = hp.get('pair') || hp.get('t');
    if (tok) return tok.trim();
  }
  const qIdx = s.indexOf('?');
  if (qIdx >= 0) {
    const qp = new URLSearchParams(s.slice(qIdx + 1).split('#')[0]);
    const tok = qp.get('pair') || qp.get('t');
    if (tok) return tok.trim();
  }
  return s;
}

function formatDeniedReason(reason) {
  switch (reason) {
    case 'pair_token_invalid_or_expired':
      return '二维码配对码已过期，直接点下方「向主机申请配对」即可在主机端确认放行。';
    case 'pair_token_required':
      return '当前来源地址不在局域网白名单内，请使用主机生成的配对二维码或完整链接。';
    case 'pairing_rate_limited':
      return '免码配对申请过于频繁，请等待 15 秒后再试，或直接重新扫码。';
    case 'pairing_approval_timeout':
      return '主机端审批超时（60 秒未确认），请点下方「向主机申请配对」重新发起。';
    case 'host_rejected_pairing':
      return '主机端拒绝了本次配对申请，可点下方「向主机申请配对」重新发起。';
    case 'browser_not_paired_or_invalid_signature':
      return '当前浏览器尚未配对（或主机刚重启），直接点下方「向主机申请配对」并在主机端确认即可。';
    case 'auth_timeout':
      return '认证超时，请检查网络连接后重试。';
    default:
      return reason ? `认证被拒绝：${reason}` : '认证被拒绝，直接点下方「向主机申请配对」即可重新发起。';
  }
}

export async function bootstrapRemoteWeb({
  canvas,
  imeInput,
  termContainer,
  onStatus,
  onRoleChange,
  onNotice,
  onAuthState,
  onZoomChange,
  onModifiersChange,
  onGestureFeedback,
  onPtySessionChange,
}) {
  let identity = await getOrCreateIdentity(false);
  const hevcOk = await probeHevcSupport();

  const hashParams = new URLSearchParams(location.hash.replace(/^#/, ''));
  const initialPairToken = hashParams.get('pair') || hashParams.get('t');
  if (initialPairToken) history.replaceState(null, '', location.pathname + location.search);

  let ws = null;
  let authenticated = false;
  let everAuthenticated = false;
  let activeRole = 'view_only';
  let activeDisplayId = 0;
  let manualDisconnect = false;
  let lastDenied = false;
  let reconnectAttempt = 0;
  let reconnectTimer = null;

  const clearReconnectTimer = () => {
    if (reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
  };

  const sendJson = (ch, msg) => {
    if (!ws || ws.readyState !== WebSocket.OPEN) return;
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
    onZoomChange,
    onModifiersChange,
    onGestureFeedback,
  });

  const terminal = new RemoteTerminalPanel(termContainer, {
    sendPtyBinary: (buf) => { if (authenticated && ws && ws.readyState === WebSocket.OPEN) ws.send(buf); },
    sendPtyCtrl: (msg) => sendJson('pty_ctrl', msg),
    onSessionChange: (sid) => onPtySessionChange?.(sid),
  });

  const scheduleAutoReconnect = () => {
    clearReconnectTimer();
    if (manualDisconnect || lastDenied || !everAuthenticated) return false;
    if (reconnectAttempt >= RECONNECT_DELAYS_MS.length) return false;

    const delay = RECONNECT_DELAYS_MS[reconnectAttempt];
    reconnectAttempt += 1;
    onAuthState?.({
      state: 'reconnecting',
      attempt: reconnectAttempt,
      maxAttempts: RECONNECT_DELAYS_MS.length,
      reason: `网络波动，正在自动重连 (${reconnectAttempt}/${RECONNECT_DELAYS_MS.length})...`,
      keyId: identity.keyId,
    });
    reconnectTimer = setTimeout(() => {
      reconnectTimer = null;
      connect(null, { silent: true });
    }, delay);
    return true;
  };

  const connect = (pairToken = null, { silent = false, forcePair = false } = {}) => {
    clearReconnectTimer();
    if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) {
      try { ws.close(); } catch {}
    }
    authenticated = false;
    manualDisconnect = false;
    lastDenied = false;

    const cleanToken = extractPairToken(pairToken || '');
    const isPairing = forcePair || Boolean(cleanToken);
    if (!silent) {
      reconnectAttempt = 0;
      onAuthState?.({
        state: isPairing ? 'waiting_approval' : 'connecting',
        reason: isPairing ? '已向主机发起配对申请，请在主机端确认 [y/N]...' : '正在使用本机书签密钥连接主机...',
        keyId: identity.keyId,
      });
    }

    const wsProto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const sock = new WebSocket(`${wsProto}//${location.host}/ws`);
    sock.binaryType = 'arraybuffer';
    ws = sock;

    sock.addEventListener('open', () => {
      if (ws !== sock) return;
      if (isPairing) {
        sendJson('auth', {
          type: 'pair_request',
          token: cleanToken,
          browser_key_id: identity.keyId,
          browser_pub_jwk: identity.pubJwk,
          user_agent_label: navigator.userAgent.slice(0, 80),
        });
      }
    });

    sock.addEventListener('message', async (ev) => {
      if (ws !== sock) return;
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
        const wasReconnecting = everAuthenticated && reconnectAttempt > 0;
        authenticated = true;
        terminal.reset();
        everAuthenticated = true;
        reconnectAttempt = 0;
        clearReconnectTimer();
        onAuthState?.({ state: 'authenticated', reason: '', keyId: identity.keyId });
        if (wasReconnecting) onNotice?.('已自动恢复连接');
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
        lastDenied = true;
        clearReconnectTimer();
        const friendly = formatDeniedReason(msg.reason);
        onNotice?.(`认证被拒绝：${msg.reason || '未知原因'}`);
        onAuthState?.({ state: 'denied', reason: friendly, rawReason: msg.reason || '', keyId: identity.keyId });
      } else if (ch === 'control' && msg.type === 'hello_ack') {
        activeRole = msg.active_role;
        activeDisplayId = msg.displays?.[0]?.display_id ?? 0;
        onRoleChange?.(activeRole, msg.displays || []);
        onStatus?.({ fps: 0, codec: hevcOk ? 'HEVC' : 'H.264', width: 0, height: 0 });
      } else if (ch === 'control' && msg.type === 'set_role') {
        activeRole = msg.role;
        onRoleChange?.(activeRole);
        onNotice?.(activeRole === 'interactive' ? '已切换为交互控制模式' : '已切换为只读模式');
      } else if (ch === 'control' && msg.type === 'error') {
        onNotice?.(`${msg.code}: ${msg.message}`);
      }
    });

    sock.addEventListener('close', () => {
      if (ws !== sock) return;
      const wasAuthed = authenticated;
      authenticated = false;
      if (manualDisconnect) {
        onAuthState?.({ state: 'disconnected', reason: '已主动断开与主机的连接。', keyId: identity.keyId });
        return;
      }
      if (lastDenied) return;
      if (scheduleAutoReconnect()) return;
      onAuthState?.({
        state: 'disconnected',
        reason: wasAuthed
          ? '与主机的连接已断开，点击重新连接即可恢复。'
          : '无法连接到主机 WebSocket，请确认主机正在运行。',
        keyId: identity.keyId,
      });
    });
  };

  // Auto-recover when returning from background (e.g. mobile app switching).
  if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState !== 'visible') return;
      if (manualDisconnect || lastDenied || !everAuthenticated) return;
      if (!ws || ws.readyState === WebSocket.CLOSED || ws.readyState === WebSocket.CLOSING) {
        reconnectAttempt = 0;
        connect(null, { silent: true });
      }
    });
  }

  connect(initialPairToken);

  return {
    viewer,
    input,
    terminal,
    getRole: () => activeRole,
    reconnect: () => connect(null),
    requestPair: (tokenOrUrl = '') => connect(tokenOrUrl, { forcePair: true }),
    requestKeyframe: () => {
      sendJson('control', { type: 'request_keyframe', display_id: activeDisplayId });
      onNotice?.('已请求刷新关键帧');
    },
    pasteClipboard: async () => {
      if (!authenticated || activeRole !== 'interactive') {
        onNotice?.('请先切换为「交互控制」后再粘贴剪贴板');
        return false;
      }
      if (!navigator.clipboard?.readText) {
        onNotice?.('当前浏览器不支持读取剪贴板，请使用「中」输入框粘贴');
        return false;
      }
      try {
        const text = await navigator.clipboard.readText();
        if (!text) {
          onNotice?.('手机剪贴板为空');
          return false;
        }
        input.commitText(text);
        onNotice?.(`已发送剪贴板内容（${text.length} 字）`);
        return true;
      } catch {
        onNotice?.('未获得剪贴板权限，请改用「中」输入框粘贴');
        return false;
      }
    },
    resetIdentity: async () => {
      clearReconnectTimer();
      everAuthenticated = false;
      identity = await getOrCreateIdentity(true);
      onNotice?.(`已重置本机密钥（${identity.keyId}），请重新配对`);
      onAuthState?.({
        state: 'denied',
        reason: '已生成新的浏览器密钥，直接点击「向主机申请配对」并在主机端确认即可。',
        keyId: identity.keyId,
      });
    },
    selectDisplay: (displayId) => {
      activeDisplayId = displayId;
      sendJson('control', { type: 'request_keyframe', display_id: displayId });
    },
    requestRole: (role) => sendJson('control', { type: 'set_role', role }),
    disconnect: () => {
      manualDisconnect = true;
      clearReconnectTimer();
      sendJson('control', { type: 'disconnect', reason: 'user_closed' });
      if (ws) ws.close();
      viewer.destroy();
      terminal.destroy();
    },
  };
}
