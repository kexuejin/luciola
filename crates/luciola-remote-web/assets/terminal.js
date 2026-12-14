// crates/luciola-remote-web/assets/terminal.js
const encoder = new TextEncoder();
const decoder = new TextDecoder();

const ANSI_KEY_MAP = {
  Enter: '\r',
  Backspace: '\x7f',
  Tab: '\t',
  Escape: '\x1b',
  ArrowUp: '\x1b[A',
  ArrowDown: '\x1b[B',
  ArrowRight: '\x1b[C',
  ArrowLeft: '\x1b[D',
  Home: '\x1b[H',
  End: '\x1b[F',
};

export class RemoteTerminalPanel {
  constructor(container, { sessionId = 1, sendPtyBinary, sendPtyCtrl, onSessionChange }) {
    this.container = container;
    this.sessionId = sessionId;
    this.sessionAdopted = false;
    this.sendPtyBinary = sendPtyBinary;
    this.sendPtyCtrl = sendPtyCtrl;
    this.onSessionChange = onSessionChange;
    this.useXterm = Boolean(typeof window !== 'undefined' && window.Terminal && window.FitAddon);
    this.mobileInput = null;

    if (this.useXterm) {
      this.term = new window.Terminal({
        cursorBlink: true,
        fontFamily: '"SF Mono", "JetBrains Mono", ui-monospace, Menlo, monospace',
        fontSize: 13,
        lineHeight: 1.45,
        theme: { background: '#0d1016', foreground: '#d8dee9', cursor: '#3dd68c' },
      });
      this.fitAddon = new window.FitAddon.FitAddon();
      this.term.loadAddon(this.fitAddon);
      this.term.open(container);
      this.term.onData((str) => this._emitBytes(encoder.encode(str)));
    } else {
      // Zero-dependency terminal fallback with full mobile keyboard + desktop key support.
      this.pre = document.createElement('pre');
      this.pre.className = 'term-output';
      this.pre.tabIndex = 0;
      this.pre.textContent = '正在等待远端 Shell 输出...\n';
      this.hasOutput = false;

      this.pre.addEventListener('keydown', (e) => {
        if (e.ctrlKey && e.key.length === 1) {
          const code = e.key.toUpperCase().charCodeAt(0) - 64;
          if (code >= 1 && code <= 26) {
            e.preventDefault();
            this._emitBytes(new Uint8Array([code]));
            return;
          }
        }
        if (ANSI_KEY_MAP[e.key]) {
          e.preventDefault();
          this._emitBytes(encoder.encode(ANSI_KEY_MAP[e.key]));
          return;
        }
        if (e.key.length === 1 && !e.ctrlKey && !e.metaKey) {
          e.preventDefault();
          this._emitBytes(encoder.encode(e.key));
        }
      });

      // Tapping output area focuses mobile input so soft keyboard opens reliably on iOS/Android.
      this.pre.addEventListener('click', () => {
        if (window.getSelection?.()?.toString()) return;
        this.mobileInput?.focus();
      });

      container.appendChild(this.pre);
    }

    let resizeTimer = null;
    this.resizeObserver = new ResizeObserver(() => {
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(() => this.fit(), 60);
    });
    this.resizeObserver.observe(container);
  }

  bindInput(inputEl) {
    this.mobileInput = inputEl;
  }

  reset() {
    this.sessionAdopted = false;
    this.hasOutput = false;
    if (this.useXterm) {
      this.term.reset();
    } else if (this.pre) {
      this.pre.textContent = '正在等待远端 Shell 输出...\n';
    }
  }

  _stripAnsi(text) {
    return text
      .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, '')
      .replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, '')
      .replace(/\x1b[@-Z\\-_]/g, '')
      .replace(/\r(?!\n)/g, '');
  }

  handlePtyPacket(buffer) {
    if (buffer.byteLength <= 5) return;
    const view = new DataView(buffer);
    const sid = view.getUint32(1, false);
    if (!this.sessionAdopted || sid !== this.sessionId) {
      this.sessionId = sid;
      this.sessionAdopted = true;
      this.onSessionChange?.(sid);
      this.fit();
    }
    const payload = new Uint8Array(buffer, 5);
    if (this.useXterm) {
      this.term.write(payload);
    } else if (this.pre) {
      if (!this.hasOutput) {
        this.pre.textContent = '';
        this.hasOutput = true;
      }
      this.pre.textContent += this._stripAnsi(decoder.decode(payload, { stream: true }));
      this.pre.scrollTop = this.pre.scrollHeight;
    }
  }

  sendText(str, appendEnter = false) {
    const out = appendEnter ? `${str}\r` : str;
    if (!out) return;
    this._emitBytes(encoder.encode(out));
  }

  sendCtrlChar(letter) {
    const code = letter.toUpperCase().charCodeAt(0) - 64;
    if (code >= 1 && code <= 26) {
      this._emitBytes(new Uint8Array([code]));
    }
  }

  sendKey(code, mods = 0) {
    // Ctrl+<letter> (bit 1)
    if ((mods & 1) && code.startsWith('Key') && code.length === 4) {
      this.sendCtrlChar(code[3]);
      return true;
    }
    const seq = ANSI_KEY_MAP[code];
    if (seq) {
      this._emitBytes(encoder.encode(seq));
      return true;
    }
    return false;
  }

  fit() {
    if (this.container.offsetParent === null || this.container.closest?.('.hidden')) return;
    if (this.useXterm) {
      this.fitAddon.fit();
      this.sendPtyCtrl({ Resize: { session_id: this.sessionId, cols: this.term.cols, rows: this.term.rows } });
    } else {
      const cols = Math.max(40, Math.floor(this.container.clientWidth / 8));
      const rows = Math.max(12, Math.floor(this.container.clientHeight / 20));
      this.sendPtyCtrl({ Resize: { session_id: this.sessionId, cols, rows } });
    }
  }

  focus() {
    if (this.useXterm) this.term.focus();
    else (this.mobileInput || this.pre)?.focus();
  }

  _emitBytes(bytes) {
    const pkt = new Uint8Array(5 + bytes.length);
    pkt[0] = 0x02;
    new DataView(pkt.buffer).setUint32(1, this.sessionId, false);
    pkt.set(bytes, 5);
    this.sendPtyBinary(pkt.buffer);
  }

  destroy() {
    this.resizeObserver.disconnect();
    if (this.useXterm) this.term.dispose();
  }
}
