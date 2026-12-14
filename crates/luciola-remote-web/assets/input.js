// crates/luciola-remote-web/assets/input.js
export const CODE_TO_HID = {
  KeyA: 0x04, KeyB: 0x05, KeyC: 0x06, KeyD: 0x07, KeyE: 0x08, KeyF: 0x09, KeyG: 0x0a,
  KeyH: 0x0b, KeyI: 0x0c, KeyJ: 0x0d, KeyK: 0x0e, KeyL: 0x0f, KeyM: 0x10, KeyN: 0x11,
  KeyO: 0x12, KeyP: 0x13, KeyQ: 0x14, KeyR: 0x15, KeyS: 0x16, KeyT: 0x17, KeyU: 0x18,
  KeyV: 0x19, KeyW: 0x1a, KeyX: 0x1b, KeyY: 0x1c, KeyZ: 0x1d,
  Digit1: 0x1e, Digit2: 0x1f, Digit3: 0x20, Digit4: 0x21, Digit5: 0x22,
  Digit6: 0x23, Digit7: 0x24, Digit8: 0x25, Digit9: 0x26, Digit0: 0x27,
  Enter: 0x28, Escape: 0x29, Backspace: 0x2a, Tab: 0x2b, Space: 0x2c,
  Minus: 0x2d, Equal: 0x2e, BracketLeft: 0x2f, BracketRight: 0x30, Backslash: 0x31,
  Semicolon: 0x33, Quote: 0x34, Backquote: 0x35, Comma: 0x36, Period: 0x37, Slash: 0x38,
  F1: 0x3a, F2: 0x3b, F3: 0x3c, F4: 0x3d, F5: 0x3e, F6: 0x3f,
  F7: 0x40, F8: 0x41, F9: 0x42, F10: 0x43, F11: 0x44, F12: 0x45,
  Home: 0x4a, PageUp: 0x4b, Delete: 0x4c, End: 0x4d, PageDown: 0x4e,
  ArrowRight: 0x4f, ArrowLeft: 0x50, ArrowDown: 0x51, ArrowUp: 0x52,
};

const BUTTON_MAP = ['left', 'middle', 'right', 'back', 'forward'];

function modMask(e) {
  return (e.ctrlKey ? 1 : 0) | (e.shiftKey ? 2 : 0) | (e.altKey ? 4 : 0) | (e.metaKey ? 8 : 0);
}

export class HidInputController {
  constructor(canvas, imeInput, { sendHid, getDisplayId, isInteractive }) {
    this.canvas = canvas;
    this.imeInput = imeInput;
    this.sendHid = sendHid;
    this.getDisplayId = getDisplayId;
    this.isInteractive = isInteractive;
    this.touchMode = 'direct';
    this.lastTouch = null;
    this._bindEvents();
  }

  setTouchMode(mode) { this.touchMode = mode; }

  commitText(utf8) {
    if (!this.isInteractive() || !utf8) return;
    this.sendHid({ kind: 'text_commit', utf8 });
  }

  sendNamedKey(code, modifiers = 0) {
    const usage = CODE_TO_HID[code];
    if (!this.isInteractive() || !usage) return;
    this.sendHid({ kind: 'key_event', hid_usage: usage, modifiers, pressed: true });
    this.sendHid({ kind: 'key_event', hid_usage: usage, modifiers, pressed: false });
  }

  _normCoords(clientX, clientY) {
    const r = this.canvas.getBoundingClientRect();
    const x = Math.min(1, Math.max(0, (clientX - r.left) / Math.max(1, r.width)));
    const y = Math.min(1, Math.max(0, (clientY - r.top) / Math.max(1, r.height)));
    return { x_norm: Math.round(x * 65535), y_norm: Math.round(y * 65535) };
  }

  _bindEvents() {
    this.canvas.addEventListener('contextmenu', (e) => e.preventDefault());

    this.canvas.addEventListener('pointermove', (e) => {
      if (!this.isInteractive()) return;
      if (e.pointerType === 'touch' && this.touchMode === 'trackpad') {
        if (this.lastTouch) {
          this.sendHid({
            kind: 'pointer_relative',
            dx: Math.round((e.clientX - this.lastTouch.x) * 1.4),
            dy: Math.round((e.clientY - this.lastTouch.y) * 1.4),
          });
        }
        this.lastTouch = { x: e.clientX, y: e.clientY };
        return;
      }
      const { x_norm, y_norm } = this._normCoords(e.clientX, e.clientY);
      this.sendHid({ kind: 'pointer_move', display_id: this.getDisplayId(), x_norm, y_norm });
    });

    this.canvas.addEventListener('pointerdown', (e) => {
      if (!this.isInteractive()) return;
      this.canvas.setPointerCapture(e.pointerId);
      if (e.pointerType === 'touch' && this.touchMode === 'trackpad') {
        this.lastTouch = { x: e.clientX, y: e.clientY };
        return;
      }
      const { x_norm, y_norm } = this._normCoords(e.clientX, e.clientY);
      this.sendHid({ kind: 'pointer_move', display_id: this.getDisplayId(), x_norm, y_norm });
      this.sendHid({ kind: 'pointer_button', button: BUTTON_MAP[e.button] || 'left', pressed: true });
    });

    this.canvas.addEventListener('pointerup', (e) => {
      if (!this.isInteractive()) return;
      if (e.pointerType === 'touch' && this.touchMode === 'trackpad') {
        this.lastTouch = null;
        return;
      }
      this.sendHid({ kind: 'pointer_button', button: BUTTON_MAP[e.button] || 'left', pressed: false });
    });

    this.canvas.addEventListener('wheel', (e) => {
      if (!this.isInteractive()) return;
      e.preventDefault();
      this.sendHid({
        kind: 'pointer_scroll',
        dx: Math.max(-32768, Math.min(32767, Math.round(e.deltaX))),
        dy: Math.max(-32768, Math.min(32767, Math.round(e.deltaY))),
      });
    }, { passive: false });

    const onKey = (pressed) => (e) => {
      if (
        !this.isInteractive()
        || this.canvas.offsetParent === null
        || document.activeElement === this.imeInput
        || e.isComposing
      ) return;
      const usage = CODE_TO_HID[e.code];
      if (!usage) return;
      e.preventDefault();
      this.sendHid({ kind: 'key_event', hid_usage: usage, modifiers: modMask(e), pressed });
    };
    window.addEventListener('keydown', onKey(true));
    window.addEventListener('keyup', onKey(false));

    this.imeInput.addEventListener('compositionend', (e) => {
      if (e.data) {
        this.commitText(e.data);
        this.imeInput.value = '';
      }
    });
  }
}
