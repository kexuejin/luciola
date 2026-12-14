// crates/luciola-remote-web/assets/terminal.js
const encoder = new TextEncoder();
const decoder = new TextDecoder();

export class RemoteTerminalPanel {
  constructor(container, { sessionId = 1, sendPtyBinary, sendPtyCtrl }) {
    this.container = container;
    this.sessionId = sessionId;
    this.sendPtyBinary = sendPtyBinary;
    this.sendPtyCtrl = sendPtyCtrl;
    this.useXterm = Boolean(typeof window !== 'undefined' && window.Terminal && window.FitAddon);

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
      // Built-in zero-dependency fallback when xterm.js vendor bundle is not yet dropped in
      this.pre = document.createElement('pre');
      this.pre.style.cssText = 'height:100%;overflow:auto;font:13px/1.55 var(--font-mono);color:#d8dee9;white-space:pre-wrap;outline:none;';
      this.pre.tabIndex = 0;
      this.pre.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') { e.preventDefault(); this._emitBytes(encoder.encode('\r')); }
        else if (e.key === 'Backspace') { e.preventDefault(); this._emitBytes(new Uint8Array([0x7f])); }
        else if (e.key.length === 1 && !e.ctrlKey && !e.metaKey) {
          e.preventDefault();
          this._emitBytes(encoder.encode(e.key));
        }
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
    if (view.getUint32(1, false) !== this.sessionId) return;
    const payload = new Uint8Array(buffer, 5);
    if (this.useXterm) {
      this.term.write(payload);
    } else if (this.pre) {
      this.pre.textContent += this._stripAnsi(decoder.decode(payload, { stream: true }));
      this.pre.scrollTop = this.pre.scrollHeight;
    }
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
    else this.pre?.focus();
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
