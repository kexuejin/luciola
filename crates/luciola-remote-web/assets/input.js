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
const MIN_SCALE = 1;
const MAX_SCALE = 5;
const LONG_PRESS_MS = 500;
const TAP_MAX_MS = 260;
const MOVE_SLOP_PX = 9;

function modMask(e) {
  return (e.ctrlKey ? 1 : 0) | (e.shiftKey ? 2 : 0) | (e.altKey ? 4 : 0) | (e.metaKey ? 8 : 0);
}

export class HidInputController {
  constructor(canvas, imeInput, {
    sendHid, getDisplayId, isInteractive, onZoomChange, onModifiersChange, onGestureFeedback,
  }) {
    this.canvas = canvas;
    this.frame = canvas.parentElement || null;
    this.stage = canvas.closest?.('#desktop-view') || this.frame || canvas;
    this.imeInput = imeInput;
    this.sendHid = sendHid;
    this.getDisplayId = getDisplayId;
    this.isInteractive = isInteractive;
    this.onZoomChange = onZoomChange;
    this.onModifiersChange = onModifiersChange;
    this.onGestureFeedback = onGestureFeedback;

    // 'direct' | 'trackpad' | 'pan'
    this.touchMode = 'direct';
    this.stickyMods = 0;

    // Viewport zoom & pan state (transform applied on .canvas-frame).
    this.scale = 1;
    this.tx = 0;
    this.ty = 0;
    this.activeTouches = new Map();
    this.twoFinger = null;
    this.panStart = null;
    this.lastTapTs = 0;

    // Single-finger touch state for direct & trackpad modes.
    this.singleTouch = null;
    this.longPressTimer = null;
    this.mousePressed = false;
    this.mouseButton = 'left';

    this._bindEvents();
  }

  setTouchMode(mode) {
    this.touchMode = mode;
    this._cancelLongPress();
    this._releasePressedIfNeeded();
  }

  toggleModifier(bit) {
    this.stickyMods ^= bit;
    this.onModifiersChange?.(this.stickyMods);
    return this.stickyMods;
  }

  clearModifiers() {
    if (this.stickyMods !== 0) {
      this.stickyMods = 0;
      this.onModifiersChange?.(0);
    }
  }

  resetZoom() {
    this.scale = 1;
    this.tx = 0;
    this.ty = 0;
    this._applyTransform();
  }

  setZoom(nextScale, pivotX = null, pivotY = null) {
    const clamped = Math.min(MAX_SCALE, Math.max(MIN_SCALE, nextScale));
    if (clamped <= 1.02) {
      this.resetZoom();
      return;
    }
    if (pivotX !== null && pivotY !== null && this.frame) {
      const r = this.frame.getBoundingClientRect();
      const cx = r.left + r.width / 2;
      const cy = r.top + r.height / 2;
      const ratio = clamped / this.scale;
      this.tx = (this.tx - (pivotX - cx)) * ratio + (pivotX - cx);
      this.ty = (this.ty - (pivotY - cy)) * ratio + (pivotY - cy);
    }
    this.scale = clamped;
    this._clampPan();
    this._applyTransform();
  }

  _clampPan() {
    if (!this.frame || this.scale <= 1) {
      this.tx = 0;
      this.ty = 0;
      return;
    }
    const baseW = this.frame.offsetWidth || 1;
    const baseH = this.frame.offsetHeight || 1;
    const maxX = Math.max(0, (baseW * (this.scale - 1)) / 2 + 48);
    const maxY = Math.max(0, (baseH * (this.scale - 1)) / 2 + 48);
    this.tx = Math.min(maxX, Math.max(-maxX, this.tx));
    this.ty = Math.min(maxY, Math.max(-maxY, this.ty));
  }

  _applyTransform() {
    if (this.frame) {
      this.frame.style.transform = this.scale <= 1.001
        ? ''
        : `translate3d(${this.tx.toFixed(1)}px, ${this.ty.toFixed(1)}px, 0) scale(${this.scale.toFixed(3)})`;
    }
    this.onZoomChange?.(this.scale);
  }

  commitText(utf8) {
    if (!this.isInteractive() || !utf8) return false;
    this.sendHid({ kind: 'text_commit', utf8 });
    return true;
  }

  sendNamedKey(code, extraMods = 0) {
    const usage = CODE_TO_HID[code];
    if (!this.isInteractive() || !usage) return false;
    const modifiers = this.stickyMods | extraMods;
    this.sendHid({ kind: 'key_event', hid_usage: usage, modifiers, pressed: true });
    this.sendHid({ kind: 'key_event', hid_usage: usage, modifiers, pressed: false });
    if (this.stickyMods !== 0) this.clearModifiers();
    return true;
  }

  clickButton(button = 'left') {
    if (!this.isInteractive()) return false;
    this.sendHid({ kind: 'pointer_button', button, pressed: true });
    this.sendHid({ kind: 'pointer_button', button, pressed: false });
    return true;
  }

  scrollStep(dx, dy) {
    if (!this.isInteractive()) return false;
    this.sendHid({
      kind: 'pointer_scroll',
      dx: Math.max(-32768, Math.min(32767, Math.round(dx))),
      dy: Math.max(-32768, Math.min(32767, Math.round(dy))),
    });
    return true;
  }

  _normCoords(clientX, clientY) {
    const r = this.canvas.getBoundingClientRect();
    const x = Math.min(1, Math.max(0, (clientX - r.left) / Math.max(1, r.width)));
    const y = Math.min(1, Math.max(0, (clientY - r.top) / Math.max(1, r.height)));
    return { x_norm: Math.round(x * 65535), y_norm: Math.round(y * 65535) };
  }

  _cancelLongPress() {
    if (this.longPressTimer) {
      clearTimeout(this.longPressTimer);
      this.longPressTimer = null;
    }
  }

  _releasePressedIfNeeded() {
    if (this.mousePressed) {
      this.mousePressed = false;
      this.sendHid({ kind: 'pointer_button', button: this.mouseButton, pressed: false });
    }
    if (this.singleTouch?.dragging) {
      this.singleTouch.dragging = false;
      this.sendHid({ kind: 'pointer_button', button: 'left', pressed: false });
    }
  }

  _fireRightClickAt(clientX, clientY, moveFirst) {
    if (!this.isInteractive()) return;
    if (moveFirst) {
      const { x_norm, y_norm } = this._normCoords(clientX, clientY);
      this.sendHid({ kind: 'pointer_move', display_id: this.getDisplayId(), x_norm, y_norm });
    }
    this.clickButton('right');
    try { navigator.vibrate?.(16); } catch {}
    this.onGestureFeedback?.({ kind: 'right_click', x: clientX, y: clientY });
  }

  _beginTwoFinger() {
    const pts = [...this.activeTouches.values()];
    if (pts.length < 2) return;
    const dx = pts[1].x - pts[0].x;
    const dy = pts[1].y - pts[0].y;
    const midX = (pts[0].x + pts[1].x) / 2;
    const midY = (pts[0].y + pts[1].y) / 2;
    this.twoFinger = {
      dist0: Math.max(1, Math.hypot(dx, dy)),
      midX0: midX,
      midY0: midY,
      lastMidX: midX,
      lastMidY: midY,
      startTs: performance.now(),
      scale0: this.scale,
      tx0: this.tx,
      ty0: this.ty,
      // 'undecided' | 'pinch' | 'scroll'
      mode: (!this.isInteractive() || this.touchMode === 'pan') ? 'pinch' : 'undecided',
      moved: false,
    };
    this.panStart = null;
    this._cancelLongPress();
    this._releasePressedIfNeeded();
    this.singleTouch = null;
  }

  _bindEvents() {
    this.canvas.addEventListener('contextmenu', (e) => e.preventDefault());

    const target = this.stage || this.canvas;
    // Prevent iOS Safari native pinch-zoom from fighting custom canvas zoom.
    for (const evt of ['gesturestart', 'gesturechange', 'gestureend']) {
      target.addEventListener(evt, (e) => e.preventDefault(), { passive: false });
    }

    target.addEventListener('pointerdown', (e) => {
      if (e.pointerType === 'touch') {
        this.activeTouches.set(e.pointerId, { x: e.clientX, y: e.clientY });
        try { target.setPointerCapture(e.pointerId); } catch {}

        if (this.activeTouches.size >= 2) {
          this._beginTwoFinger();
          return;
        }

        const panOnly = !this.isInteractive() || this.touchMode === 'pan';
        if (panOnly) {
          const now = performance.now();
          if (now - this.lastTapTs < 280) {
            this.lastTapTs = 0;
            if (this.scale > 1.1) this.resetZoom();
            else this.setZoom(2.2, e.clientX, e.clientY);
            return;
          }
          this.lastTapTs = now;
          if (this.scale > 1.02) {
            this.panStart = { x: e.clientX, y: e.clientY, tx: this.tx, ty: this.ty };
          }
          return;
        }

        // Interactive single-finger touch (direct or trackpad).
        if (e.target !== this.canvas) return;
        const now = performance.now();
        this.singleTouch = {
          id: e.pointerId,
          startX: e.clientX,
          startY: e.clientY,
          lastX: e.clientX,
          lastY: e.clientY,
          startTs: now,
          moved: false,
          dragging: false,
          longPressFired: false,
        };

        if (this.touchMode === 'direct') {
          const { x_norm, y_norm } = this._normCoords(e.clientX, e.clientY);
          this.sendHid({ kind: 'pointer_move', display_id: this.getDisplayId(), x_norm, y_norm });
          this._cancelLongPress();
          this.longPressTimer = setTimeout(() => {
            if (!this.singleTouch || this.singleTouch.moved || this.activeTouches.size !== 1) return;
            this.singleTouch.longPressFired = true;
            this._fireRightClickAt(this.singleTouch.startX, this.singleTouch.startY, true);
          }, LONG_PRESS_MS);
        } else if (this.touchMode === 'trackpad') {
          // Double-tap-and-hold initiates left-button drag in trackpad mode.
          if (now - this.lastTapTs < 260) {
            this.singleTouch.dragging = true;
            this.sendHid({ kind: 'pointer_button', button: 'left', pressed: true });
          }
        }
        return;
      }

      // Desktop mouse / stylus.
      if (e.target !== this.canvas || !this.isInteractive()) return;
      try { this.canvas.setPointerCapture(e.pointerId); } catch {}
      const { x_norm, y_norm } = this._normCoords(e.clientX, e.clientY);
      const btn = BUTTON_MAP[e.button] || 'left';
      this.sendHid({ kind: 'pointer_move', display_id: this.getDisplayId(), x_norm, y_norm });
      this.sendHid({ kind: 'pointer_button', button: btn, pressed: true });
      this.mousePressed = true;
      this.mouseButton = btn;
    });

    target.addEventListener('pointermove', (e) => {
      if (e.pointerType === 'touch' && this.activeTouches.has(e.pointerId)) {
        this.activeTouches.set(e.pointerId, { x: e.clientX, y: e.clientY });

        if (this.activeTouches.size >= 2 && this.twoFinger) {
          const pts = [...this.activeTouches.values()];
          const dist = Math.max(1, Math.hypot(pts[1].x - pts[0].x, pts[1].y - pts[0].y));
          const midX = (pts[0].x + pts[1].x) / 2;
          const midY = (pts[0].y + pts[1].y) / 2;
          const distDelta = Math.abs(dist - this.twoFinger.dist0);
          const midDelta = Math.hypot(midX - this.twoFinger.midX0, midY - this.twoFinger.midY0);

          if (distDelta > 10 || midDelta > 10) this.twoFinger.moved = true;

          // Decide between two-finger scroll vs pinch zoom in Interactive mode.
          if (this.twoFinger.mode === 'undecided') {
            if (distDelta >= 22) {
              this.twoFinger.mode = 'pinch';
            } else if (midDelta >= 14 && distDelta < 16) {
              this.twoFinger.mode = 'scroll';
            } else {
              this.twoFinger.lastMidX = midX;
              this.twoFinger.lastMidY = midY;
              return;
            }
          }

          if (this.twoFinger.mode === 'scroll') {
            const sdx = (midX - this.twoFinger.lastMidX) * 2.2;
            const sdy = (midY - this.twoFinger.lastMidY) * 2.2;
            this.twoFinger.lastMidX = midX;
            this.twoFinger.lastMidY = midY;
            if (Math.abs(sdx) >= 1 || Math.abs(sdy) >= 1) {
              this.scrollStep(sdx, sdy);
            }
            return;
          }

          // Pinch-to-zoom + midpoint-anchored pan.
          const nextScale = Math.min(
            MAX_SCALE,
            Math.max(MIN_SCALE, this.twoFinger.scale0 * (dist / this.twoFinger.dist0)),
          );
          if (nextScale <= 1.02) {
            this.scale = 1;
            this.tx = 0;
            this.ty = 0;
          } else {
            const ratio = nextScale / this.twoFinger.scale0;
            const r = this.frame.getBoundingClientRect();
            const cx = r.left + r.width / 2 - this.tx;
            const cy = r.top + r.height / 2 - this.ty;
            const ox = this.twoFinger.midX0 - cx;
            const oy = this.twoFinger.midY0 - cy;
            this.scale = nextScale;
            this.tx = (this.twoFinger.tx0 - ox) * ratio + ox + (midX - this.twoFinger.midX0);
            this.ty = (this.twoFinger.ty0 - oy) * ratio + oy + (midY - this.twoFinger.midY0);
            this._clampPan();
          }
          this._applyTransform();
          return;
        }

        if (this.panStart && (!this.isInteractive() || this.touchMode === 'pan')) {
          this.tx = this.panStart.tx + (e.clientX - this.panStart.x);
          this.ty = this.panStart.ty + (e.clientY - this.panStart.y);
          this._clampPan();
          this._applyTransform();
          return;
        }

        if (this.singleTouch && this.singleTouch.id === e.pointerId && this.isInteractive()) {
          const st = this.singleTouch;
          const totalMove = Math.hypot(e.clientX - st.startX, e.clientY - st.startY);
          if (totalMove > MOVE_SLOP_PX) {
            st.moved = true;
            this._cancelLongPress();
          }

          if (this.touchMode === 'trackpad') {
            const dx = Math.round((e.clientX - st.lastX) * 1.5);
            const dy = Math.round((e.clientY - st.lastY) * 1.5);
            if (dx !== 0 || dy !== 0) {
              this.sendHid({ kind: 'pointer_relative', dx, dy });
            }
          } else if (this.touchMode === 'direct' && !st.longPressFired) {
            if (st.moved && !st.dragging) {
              st.dragging = true;
              this.sendHid({ kind: 'pointer_button', button: 'left', pressed: true });
            }
            const { x_norm, y_norm } = this._normCoords(e.clientX, e.clientY);
            this.sendHid({ kind: 'pointer_move', display_id: this.getDisplayId(), x_norm, y_norm });
          }
          st.lastX = e.clientX;
          st.lastY = e.clientY;
          return;
        }
        return;
      }

      // Desktop mouse move.
      if (this.twoFinger || e.target !== this.canvas || !this.isInteractive()) return;
      const { x_norm, y_norm } = this._normCoords(e.clientX, e.clientY);
      this.sendHid({ kind: 'pointer_move', display_id: this.getDisplayId(), x_norm, y_norm });
    });

    const onPointerEnd = (e) => {
      if (e.pointerType === 'touch') {
        const wasTwoFinger = this.twoFinger;
        this.activeTouches.delete(e.pointerId);

        if (wasTwoFinger && this.activeTouches.size === 0) {
          const dt = performance.now() - wasTwoFinger.startTs;
          if (!wasTwoFinger.moved && dt < TAP_MAX_MS && this.isInteractive() && this.touchMode !== 'pan') {
            this._fireRightClickAt(
              wasTwoFinger.midX0,
              wasTwoFinger.midY0,
              this.touchMode === 'direct',
            );
          }
          this.twoFinger = null;
        } else if (this.activeTouches.size < 2 && this.activeTouches.size > 0) {
          // Wait until both fingers lift before resetting twoFinger tap detection.
        }

        if (this.activeTouches.size === 0) {
          this.panStart = null;
        }

        if (this.singleTouch && this.singleTouch.id === e.pointerId) {
          const st = this.singleTouch;
          this._cancelLongPress();
          this.singleTouch = null;

          if (this.isInteractive()) {
            const dt = performance.now() - st.startTs;
            if (st.dragging) {
              this.sendHid({ kind: 'pointer_button', button: 'left', pressed: false });
            } else if (!st.longPressFired && !st.moved && dt < 420) {
              if (this.touchMode === 'direct') {
                const { x_norm, y_norm } = this._normCoords(st.startX, st.startY);
                this.sendHid({ kind: 'pointer_move', display_id: this.getDisplayId(), x_norm, y_norm });
                this.clickButton('left');
              } else if (this.touchMode === 'trackpad') {
                this.clickButton('left');
                this.lastTapTs = performance.now();
              }
            }
          }
        }
        return;
      }

      if (!this.isInteractive()) return;
      if (this.mousePressed) {
        this.mousePressed = false;
        this.sendHid({ kind: 'pointer_button', button: this.mouseButton, pressed: false });
      }
    };

    target.addEventListener('pointerup', onPointerEnd);
    target.addEventListener('pointercancel', onPointerEnd);

    this.canvas.addEventListener('wheel', (e) => {
      if (!this.isInteractive()) return;
      e.preventDefault();
      this.scrollStep(e.deltaX, e.deltaY);
    }, { passive: false });

    const onKey = (pressed) => (e) => {
      if (
        !this.isInteractive()
        || this.canvas.closest?.('.hidden')
        || document.activeElement === this.imeInput
        || e.isComposing
      ) return;
      const usage = CODE_TO_HID[e.code];
      if (!usage) return;
      e.preventDefault();
      const modifiers = modMask(e) | this.stickyMods;
      this.sendHid({ kind: 'key_event', hid_usage: usage, modifiers, pressed });
      if (!pressed && this.stickyMods !== 0) this.clearModifiers();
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
