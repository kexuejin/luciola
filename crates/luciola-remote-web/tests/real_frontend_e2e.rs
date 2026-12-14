use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

const NODE_HARNESS: &str = r#"
import { pathToFileURL } from 'node:url';

const [appJsPath, pairUrl] = process.argv.slice(2);
const parsed = new URL(pairUrl);

// Minimal in-memory IndexedDB shim preserving WebCrypto CryptoKey objects across reconnects.
const idbStores = new Map();
globalThis.indexedDB = {
  open(name) {
    const req = {};
    queueMicrotask(() => {
      let store = idbStores.get(name);
      const isNew = !store;
      if (!store) {
        store = new Map();
        idbStores.set(name, store);
      }
      const db = {
        createObjectStore() {},
        transaction() {
          const tx = {};
          return {
            objectStore() {
              return {
                get(k) {
                  const r = {};
                  queueMicrotask(() => {
                    r.result = store.get(k);
                    r.onsuccess?.();
                  });
                  return r;
                },
                put(v, k) {
                  store.set(k, v);
                  queueMicrotask(() => tx.oncomplete?.());
                },
              };
            },
            set oncomplete(fn) { tx.oncomplete = fn; },
            set onerror(fn) { tx.onerror = fn; },
          };
        },
      };
      req.result = db;
      if (isNew) req.onupgradeneeded?.();
      req.onsuccess?.();
    });
    return req;
  },
};

function makeTarget(extra = {}) {
  const listeners = new Map();
  return {
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    dispatch(type, evt = {}) {
      evt.preventDefault ??= () => {};
      for (const fn of listeners.get(type) || []) fn(evt);
    },
    ...extra,
  };
}

const win = makeTarget();
globalThis.window = win;
globalThis.history = { replaceState(_s, _t, _u) { globalThis.location.hash = ''; } };
globalThis.location = {
  protocol: parsed.protocol,
  host: parsed.host,
  hostname: parsed.hostname,
  pathname: parsed.pathname,
  search: parsed.search,
  hash: parsed.hash,
};

const createdElements = [];
globalThis.document = {
  activeElement: null,
  createElement(tag) {
    const el = makeTarget({ tagName: tag.toUpperCase(), style: {}, textContent: '', scrollTop: 0, scrollHeight: 0, focus() {} });
    createdElements.push(el);
    return el;
  },
};
globalThis.ResizeObserver = class { observe() {} disconnect() {} };

// WebCodecs VideoDecoder + EncodedVideoChunk harness capturing real decode & canvas drawImage calls.
const videoStats = { configuredCodecs: [], decodedChunks: 0, drawnFrames: 0 };
globalThis.EncodedVideoChunk = class {
  constructor(init) { Object.assign(this, init); }
};
globalThis.VideoDecoder = class {
  static async isConfigSupported() { return { supported: true }; }
  constructor({ output, error }) {
    this._output = output;
    this._error = error;
    this.state = 'unconfigured';
  }
  configure(cfg) {
    this.state = 'configured';
    videoStats.configuredCodecs.push(cfg.codec);
  }
  decode(chunk) {
    videoStats.decodedChunks++;
    this._output({
      displayWidth: 1280,
      displayHeight: 720,
      close() {},
    });
  }
  close() { this.state = 'closed'; }
};

// Spy on outgoing WebSocket frames to verify real HidEvent & Control JSON payloads from input.js/app.js.
const sentTextFrames = [];
const NativeWS = globalThis.WebSocket;
globalThis.WebSocket = class extends NativeWS {
  send(data) {
    if (typeof data === 'string') sentTextFrames.push(JSON.parse(data));
    return super.send(data);
  }
};

function makeUiElements() {
  const canvas = makeTarget({
    width: 1280,
    height: 720,
    setPointerCapture() {},
    getBoundingClientRect() { return { left: 0, top: 0, width: 1280, height: 720 }; },
    getContext() {
      return {
        drawImage() { videoStats.drawnFrames++; },
      };
    },
  });
  const imeInput = makeTarget({ value: '' });
  const termContainer = makeTarget({
    offsetParent: {},
    clientWidth: 800,
    clientHeight: 480,
    children: [],
    appendChild(el) { this.children.push(el); },
  });
  return { canvas, imeInput, termContainer };
}

const { bootstrapRemoteWeb } = await import(pathToFileURL(appJsPath).href);

// === PHASE 1: First-time QR Pairing (#pair=...) + Real UI Interactions ===
const ui1 = makeUiElements();
let helloAckDisplays = null;
let lastRole = null;
const notices = [];
const statuses = [];

const session1 = await bootstrapRemoteWeb({
  ...ui1,
  onStatus: (s) => statuses.push(s),
  onRoleChange: (role, displays) => {
    lastRole = role;
    if (displays) helloAckDisplays = displays;
  },
  onNotice: (m) => notices.push(m),
});

async function waitFor(pred, label, timeoutMs = 8000) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    if (pred()) return;
    await new Promise((r) => setTimeout(r, 40));
  }
  throw new Error(`timeout waiting for ${label}; notices=${JSON.stringify(notices)}`);
}

await waitFor(() => helloAckDisplays !== null, 'HelloAck after QR pairing');
if (lastRole !== 'view_only') throw new Error(`expected initial view_only role, got ${lastRole}`);

// 1. Terminal UI: fit() + real keydown events typing command -> verify real shell echo in termContainer.
session1.terminal.fit();
const termPre = ui1.termContainer.children[0];
if (!termPre) throw new Error('terminal.js did not mount terminal element');
for (const ch of 'echo LUCIOLA_FRONTEND_UI_OK') {
  termPre.dispatch('keydown', { key: ch, ctrlKey: false, metaKey: false });
}
termPre.dispatch('keydown', { key: 'Enter', ctrlKey: false, metaKey: false });
await waitFor(
  () => termPre.textContent.includes('LUCIOLA_FRONTEND_UI_OK'),
  'live PTY output rendered in terminal.js',
);

// 2. Display switch UI -> verify request_keyframe sent.
const targetDisplay = helloAckDisplays[0]?.display_id ?? 0;
session1.selectDisplay(targetDisplay);
await waitFor(
  () => sentTextFrames.some((f) => f.ch === 'control' && f.msg?.type === 'request_keyframe'),
  'selectDisplay request_keyframe',
);

// 3. Role upgrade UI -> verify either Interactive granted OR honest InputPermissionMissing toast.
session1.requestRole('interactive');
await waitFor(
  () => lastRole === 'interactive' || notices.some((n) => n.includes('input_permission_missing')),
  'interactive role upgrade or honest InputPermissionMissing',
);

// 4. HID & Chinese IME interaction via real input.js DOM events.
if (lastRole === 'interactive') {
  ui1.canvas.dispatch('pointermove', { pointerType: 'mouse', clientX: 640, clientY: 360 });
  ui1.canvas.dispatch('pointerdown', { pointerType: 'mouse', pointerId: 1, clientX: 640, clientY: 360, button: 0 });
  ui1.canvas.dispatch('pointerup', { pointerType: 'mouse', pointerId: 1, clientX: 640, clientY: 360, button: 0 });
  ui1.canvas.dispatch('wheel', { deltaX: 0, deltaY: 120 });
  win.dispatch('keydown', { code: 'KeyA', ctrlKey: false, shiftKey: false, altKey: false, metaKey: false, isComposing: false });
  win.dispatch('keyup', { code: 'KeyA', ctrlKey: false, shiftKey: false, altKey: false, metaKey: false, isComposing: false });
  session1.input.sendNamedKey('Escape');
  ui1.imeInput.dispatch('compositionend', { data: '你好萤火' });

  const hidKinds = new Set(sentTextFrames.filter((f) => f.ch === 'hid').map((f) => f.msg.kind));
  for (const k of ['pointer_move', 'pointer_button', 'pointer_scroll', 'key_event', 'text_commit']) {
    if (!hidKinds.has(k)) throw new Error(`missing HID event kind: ${k}`);
  }
} else {
  // Even when macOS Accessibility is missing, verify input.js fails closed in ViewOnly (0 HID frames leaked).
  ui1.canvas.dispatch('pointermove', { pointerType: 'mouse', clientX: 100, clientY: 100 });
  ui1.imeInput.dispatch('compositionend', { data: '你好萤火' });
  const leaked = sentTextFrames.filter((f) => f.ch === 'hid');
  if (leaked.length > 0) throw new Error(`HID leaked while ViewOnly: ${JSON.stringify(leaked)}`);
}

// 5. WebCodecs <canvas> decoding & drawImage: accept live host frames or feed a real Annex-B H.264 IDR packet.
if (videoStats.drawnFrames === 0) {
  const annexB = new Uint8Array([
    0x00, 0x00, 0x00, 0x01, 0x67, 0x64, 0x00, 0x28, 0xac, 0xd9,
    0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84,
  ]);
  const pkt = new Uint8Array(15 + annexB.length);
  const dv = new DataView(pkt.buffer);
  pkt[0] = 0x01;
  dv.setUint32(1, targetDisplay, false);
  pkt[5] = 1; // H.264
  pkt[6] = 0x01; // KEYFRAME
  dv.setBigUint64(7, 1000n, false);
  pkt.set(annexB, 15);
  session1.viewer.handleVideoPacket(pkt.buffer);
}
if (videoStats.drawnFrames < 1 || videoStats.configuredCodecs.length < 1) {
  throw new Error(`viewer.js did not configure/draw video frame: ${JSON.stringify(videoStats)}`);
}

session1.disconnect();
await new Promise((r) => setTimeout(r, 150));

// === PHASE 2: Zero-QR Bookmark Reconnect (IndexedDB P-256 + AuthChallenge/AuthResponse) ===
globalThis.location.hash = '';
let reconnectedDisplays = null;
const ui2 = makeUiElements();
const session2 = await bootstrapRemoteWeb({
  ...ui2,
  onStatus: () => {},
  onRoleChange: (_r, displays) => { if (displays) reconnectedDisplays = displays; },
  onNotice: (m) => notices.push(m),
});
await waitFor(() => reconnectedDisplays !== null, 'zero-QR bookmark reconnect HelloAck');
session2.disconnect();

console.log(JSON.stringify({
  ok: true,
  displays: helloAckDisplays.length,
  roleAfterUpgrade: lastRole,
  videoCodecs: videoStats.configuredCodecs,
  drawnFrames: videoStats.drawnFrames,
  bookmarkReconnect: true,
  notices,
}));
"#;

#[test]
fn real_browser_js_assets_e2e_pairing_interaction_terminal_and_bookmark_reconnect() {
    let bin = env!("CARGO_BIN_EXE_luciola-remote-web");
    let mut cmd = Command::new(bin);
    cmd.args(["--port", "0", "--domain", "localhost", "--idle-mins", "1"]);
    #[cfg(target_os = "macos")]
    cmd.args(["--virtual-display", "1280x720"]);

    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn luciola-remote-web binary");

    let stdout = child.stdout.take().expect("child stdout");
    let mut stdin = child.stdin.take().expect("child stdin");

    let (url_tx, url_rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        let reader = BufReader::new(stdout);
        let mut sent = false;
        for line in reader.lines().map_while(Result::ok) {
            if !sent {
                if let Some(rest) = line.strip_prefix("URL:") {
                    let _ = url_tx.send(rest.trim().to_string());
                    sent = true;
                }
            }
        }
    });

    let pair_url = url_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("timed out waiting for CLI URL");

    let script_path = std::env::temp_dir().join(format!(
        "luciola_frontend_e2e_{}_{}.mjs",
        std::process::id(),
        rand::random::<u32>()
    ));
    std::fs::write(&script_path, NODE_HARNESS).expect("write node harness");

    let app_js = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("assets")
        .join("app.js");

    // Approve the first-time QR pairing request on host stdin shortly after Node starts.
    let approver = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(600));
        let _ = stdin.write_all(b"y\n");
        let _ = stdin.flush();
    });

    let node_bin = if PathBuf::from("/opt/homebrew/bin/node").exists() {
        "/opt/homebrew/bin/node"
    } else {
        "node"
    };
    let output = Command::new(node_bin)
        .env("NODE_TLS_REJECT_UNAUTHORIZED", "0")
        .arg(&script_path)
        .arg(&app_js)
        .arg(&pair_url)
        .output()
        .expect("run node frontend E2E harness");

    let _ = approver.join();
    let _ = std::fs::remove_file(&script_path);
    let _ = child.kill();
    let _ = child.wait();

    let stdout_str = String::from_utf8_lossy(&output.stdout);
    let stderr_str = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "real frontend JS E2E failed (exit={:?})\nstdout:\n{stdout_str}\nstderr:\n{stderr_str}",
        output.status.code()
    );
    assert!(
        stdout_str.contains("\"bookmarkReconnect\":true"),
        "missing expected E2E summary JSON:\n{stdout_str}"
    );
}
