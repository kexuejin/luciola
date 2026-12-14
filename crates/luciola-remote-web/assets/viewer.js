// crates/luciola-remote-web/assets/viewer.js
const FLAG_KEYFRAME = 0x01;

/** Extract H.264 SPS from an Annex-B keyframe to build an exact avc1.PPCCLL codec string. */
export function parseAvcCodecFromAnnexB(data) {
  for (let i = 0; i + 6 < data.length; i++) {
    let scLen = 0;
    if (data[i] === 0 && data[i + 1] === 0 && data[i + 2] === 1) scLen = 3;
    else if (data[i] === 0 && data[i + 1] === 0 && data[i + 2] === 0 && data[i + 3] === 1) scLen = 4;
    if (!scLen) continue;
    const nalStart = i + scLen;
    if ((data[nalStart] & 0x1f) === 7 && nalStart + 3 < data.length) {
      const hex = (n) => n.toString(16).padStart(2, '0').toUpperCase();
      return `avc1.${hex(data[nalStart + 1])}${hex(data[nalStart + 2])}${hex(data[nalStart + 3])}`;
    }
  }
  return 'avc1.640028';
}

export async function probeHevcSupport() {
  if (typeof VideoDecoder === 'undefined') return false;
  try {
    const res = await VideoDecoder.isConfigSupported({
      codec: 'hvc1.1.6.L120.90',
      hardwareAcceleration: 'prefer-hardware',
      optimizeForLatency: true,
    });
    return Boolean(res.supported);
  } catch {
    return false;
  }
}

export class WebCodecsViewer {
  constructor(canvas, { onRequestKeyframe, onStats }) {
    this.canvas = canvas;
    this.ctx = canvas.getContext('2d', { alpha: false, desynchronized: true });
    this.onRequestKeyframe = onRequestKeyframe;
    this.onStats = onStats;

    this.decoder = null;
    this.activeCodecStr = null;
    this.activeDisplayId = 0;
    this.waitingForKey = true;
    this.framesInWindow = 0;
    this.lastStatsTs = performance.now();
    this.videoWidth = 0;
    this.videoHeight = 0;
  }

  handleVideoPacket(buffer) {
    if (buffer.byteLength <= 15) return;
    const view = new DataView(buffer);
    const displayId = view.getUint32(1, false);
    const codecId = view.getUint8(5);
    const flags = view.getUint8(6);
    const ptsUs = Number(view.getBigUint64(7, false));
    const isKey = (flags & FLAG_KEYFRAME) !== 0;
    const nalBytes = new Uint8Array(buffer, 15);

    this.activeDisplayId = displayId;
    if (this.waitingForKey && !isKey) return;

    if (isKey) {
      const codecStr = codecId === 2 ? 'hvc1.1.6.L120.90' : parseAvcCodecFromAnnexB(nalBytes);
      if (!this.decoder || this.decoder.state === 'closed' || this.activeCodecStr !== codecStr) {
        this._initDecoder(codecStr);
      }
      this.waitingForKey = false;
    }

    if (!this.decoder || this.decoder.state !== 'configured') return;

    try {
      this.decoder.decode(new EncodedVideoChunk({
        type: isKey ? 'key' : 'delta',
        timestamp: ptsUs,
        data: nalBytes,
      }));
    } catch {
      this._recover();
    }
  }

  _initDecoder(codecStr) {
    this.destroy();
    this.activeCodecStr = codecStr;
    this.decoder = new VideoDecoder({
      output: (frame) => {
        const resChanged = this.canvas.width !== frame.displayWidth || this.canvas.height !== frame.displayHeight;
        if (resChanged) {
          this.canvas.width = frame.displayWidth;
          this.canvas.height = frame.displayHeight;
          this.canvas.style.aspectRatio = `${frame.displayWidth} / ${frame.displayHeight}`;
          this.videoWidth = frame.displayWidth;
          this.videoHeight = frame.displayHeight;
        }
        this.ctx.drawImage(frame, 0, 0);
        frame.close();

        this.framesInWindow++;
        const now = performance.now();
        if (resChanged || now - this.lastStatsTs >= 1000) {
          const elapsed = Math.max(1, now - this.lastStatsTs);
          const fps = now - this.lastStatsTs >= 1000
            ? Math.round((this.framesInWindow * 1000) / elapsed)
            : this.framesInWindow;
          if (now - this.lastStatsTs >= 1000) {
            this.framesInWindow = 0;
            this.lastStatsTs = now;
          }
          this.onStats?.({
            fps,
            codec: codecStr.startsWith('hvc1') ? 'HEVC' : 'H.264',
            width: this.videoWidth,
            height: this.videoHeight,
          });
        }
      },
      error: () => this._recover(),
    });
    this.decoder.configure({
      codec: codecStr,
      hardwareAcceleration: 'prefer-hardware',
      optimizeForLatency: true,
    });
  }

  _recover() {
    this.waitingForKey = true;
    this.destroy();
    this.onRequestKeyframe?.(this.activeDisplayId);
  }

  destroy() {
    if (this.decoder && this.decoder.state !== 'closed') {
      try { this.decoder.close(); } catch {}
    }
    this.decoder = null;
  }
}
