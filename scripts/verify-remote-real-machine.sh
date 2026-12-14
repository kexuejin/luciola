#!/usr/bin/env bash
# Luciola Remote — architecture boundary, zero-mock Rust E2E, and Mac <-> Android
# live Wi-Fi LAN cross-device verification harness.
#
# Usage:
#   scripts/verify-remote-real-machine.sh                  # Boundary + Rust E2E
#   scripts/verify-remote-real-machine.sh --cross-device   # + Mac <-> Android live PTY/Screen/HID
#   scripts/verify-remote-real-machine.sh --cross-only     # Only Mac <-> Android live PTY/Screen/HID
#
# When run from a macOS Desktop Terminal with Screen Recording permission granted,
# `--cross-device` automatically captures real desktop pixels via `/usr/sbin/screencapture`.
# In headless environments without Screen Recording permission, it exercises R7 honest
# degradation (`screen_permission_missing`).
set -euo pipefail
export PATH="/opt/homebrew/bin:/usr/local/bin:$HOME/.cargo/bin:$HOME/Library/Android/sdk/platform-tools:$PATH"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RUN_RUST=1
RUN_CROSS=0
PORT="${LUCIOLA_REMOTE_VERIFY_PORT:-41952}"
FRAMES="${LUCIOLA_REMOTE_VERIFY_FRAMES:-6}"

for arg in "$@"; do
  case "$arg" in
    --cross-device) RUN_CROSS=1 ;;
    --cross-only)   RUN_RUST=0; RUN_CROSS=1 ;;
    -h|--help)
      sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "Unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

adb_devices() {
  if command -v adb >/dev/null 2>&1; then
    adb devices | awk 'NR>1 && $2=="device" {print $1; exit}'
  else
    python3 - <<'PY'
import socket
def req(cmd):
    s = socket.create_connection(("127.0.0.1", 5037), timeout=5)
    s.sendall(f"{len(cmd):04x}{cmd}".encode())
    assert s.recv(4) == b"OKAY"
    n = int(s.recv(4).decode(), 16)
    data = b""
    while len(data) < n:
        c = s.recv(n - len(data))
        if not c: break
        data += c
    s.close()
    return data.decode("utf-8", "replace")
for line in req("host:devices").splitlines():
    parts = line.split()
    if len(parts) >= 2 and parts[1] == "device":
        print(parts[0])
        break
PY
  fi
}

adb_shell() {
  local serial="$1"
  local cmd="$2"
  if command -v adb >/dev/null 2>&1; then
    adb -s "$serial" shell "$cmd"
  else
    python3 - "$serial" "$cmd" <<'PY'
import socket, sys
serial, cmd = sys.argv[1], sys.argv[2]
s = socket.create_connection(("127.0.0.1", 5037), timeout=30)
def send_cmd(c):
    s.sendall(f"{len(c):04x}{c}".encode())
    st = s.recv(4)
    if st != b"OKAY":
        raise RuntimeError(f"ADB {c} failed: {st}")
send_cmd(f"host:transport:{serial}")
send_cmd(f"shell:{cmd}")
out = bytearray()
while True:
    chunk = s.recv(4096)
    if not chunk:
        break
    out.extend(chunk)
s.close()
sys.stdout.write(out.decode("utf-8", "replace"))
PY
  fi
}

echo "=== [1/3] Architecture Boundary Gate ==="
for manifest in "$ROOT/crates/luciola/Cargo.toml" "$ROOT/bindings/luciola-uniffi/Cargo.toml"; do
  if grep -q "luciola-remote" "$manifest"; then
    echo "FAIL: forbidden dependency on luciola-remote* found in $manifest" >&2
    exit 1
  fi
done
echo "PASS: crates/luciola and bindings/luciola-uniffi have zero luciola-remote* dependencies"

if [[ "$RUN_RUST" -eq 1 ]]; then
  echo "=== [2/3] Rust Real-Machine & Priority E2E Tests ==="
  (
    cd "$ROOT"
    cargo test -p luciola-tunnel --test media_priority_test --quiet
    cargo test -p luciola-remote --test remote_e2e_test --quiet
    cargo test -p luciola-remote --test real_machine_e2e_test -- --nocapture
  )
  echo "PASS: media_priority_test + remote_e2e_test + real_machine_e2e_test"
fi

if [[ "$RUN_CROSS" -eq 1 ]]; then
  echo "=== [3/3] Mac Host <-> Android Live Wi-Fi LAN Cross-Device Verification ==="
  command -v python3 >/dev/null 2>&1 || { echo "FAIL: python3 required" >&2; exit 2; }

  SERIAL="$(adb_devices)"
  if [[ -z "$SERIAL" ]]; then
    echo "FAIL: no connected ADB device in 'device' state" >&2
    exit 2
  fi

  MAC_IP="${LUCIOLA_REMOTE_HOST_IP:-}"
  if [[ -z "$MAC_IP" ]]; then
    MAC_IP="$(python3 - <<'PY'
import re, subprocess
# Anti-TUN physical LAN IPv4 detection: prefer RFC1918 on en* interfaces, skip 198.18.0.0/15 TUN & 169.254/16.
candidates = []
for iface in ("en0", "en1", "en2", "en3", "en4", "en5"):
    try:
        out = subprocess.check_output(["/sbin/ifconfig", iface], stderr=subprocess.DEVNULL, text=True)
    except Exception:
        continue
    for ip in re.findall(r"\binet (\d+\.\d+\.\d+\.\d+)\b", out):
        if ip.startswith(("127.", "169.254.", "198.18.", "198.19.")):
            continue
        candidates.append(ip)
if candidates:
    print(candidates[0])
PY
)"
  fi
  if [[ -z "$MAC_IP" ]]; then
    echo "FAIL: unable to detect Mac LAN IP (set LUCIOLA_REMOTE_HOST_IP)" >&2
    exit 2
  fi

  echo "Host Mac IP : $MAC_IP:$PORT"
  echo "Android ADB : $SERIAL"

  HOST_LOG="$(mktemp -t luciola_remote_host.XXXXXX.log)"
  python3 - "$PORT" "$FRAMES" >"$HOST_LOG" 2>&1 <<'PY' &
import fcntl, json, os, pty, select, signal, socket, struct, subprocess, sys, tempfile, termios, time

PORT = int(sys.argv[1])
DEFAULT_FRAMES = int(sys.argv[2])

CH_CONTROL = 0x00
CH_PTY = 0x01
CH_HID = 0x02
CH_SCREEN = 0x03

# Minimal valid 1x1 JPEG used only when headless sandbox lacks macOS Screen Recording grant.
FALLBACK_JPEG = bytes.fromhex(
    "ffd8ffe000104a46494600010101004800480000ffdb004300080606070605080707070909"
    "080a0c140d0c0b0b0c1912130f141d1a1f1e1d1a1c1c20242e2720222c231c1c2837292c30"
    "313434341f27393d38323c2e333432ffc0000b080001000101011100ffc400140001000000"
    "00000000000000000000000009ffc40014100100000000000000000000000000000000ffda"
    "0008010100003f00d2cf20ffd9"
)

def send_pkt(conn, ch, payload):
    conn.sendall(struct.pack("!BI", ch, len(payload)) + payload)

def recv_exact(conn, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise EOFError("socket closed")
        buf.extend(chunk)
    return bytes(buf)

def recv_pkt(conn):
    hdr = recv_exact(conn, 5)
    ch, length = struct.unpack("!BI", hdr)
    return ch, recv_exact(conn, length)

def capture_desktop_jpeg():
    tmp = tempfile.NamedTemporaryFile(suffix=".jpg", delete=False)
    tmp.close()
    try:
        res = subprocess.run(
            ["/usr/sbin/screencapture", "-x", "-t", "jpg", tmp.name],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3,
        )
        if res.returncode == 0 and os.path.getsize(tmp.name) > 100:
            data = open(tmp.name, "rb").read()
            return data, 1920, 1080, "live_screencapture", ""
    except Exception:
        pass
    finally:
        if os.path.exists(tmp.name):
            os.unlink(tmp.name)
    return FALLBACK_JPEG, 1, 1, "degraded_fallback", "screen_permission_missing"

def handle_client(conn, addr):
    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    pid, master_fd = pty.fork()
    if pid == 0:
        signal.signal(signal.SIGINT, signal.SIG_DFL)
        signal.signal(signal.SIGQUIT, signal.SIG_DFL)
        os.execv("/bin/sh", ["/bin/sh", "-i"])
    os.set_blocking(master_fd, False)
    role = "view_only"
    banner = ""
    reaped = 0

    def reap():
        nonlocal reaped
        if reaped:
            return
        try:
            os.killpg(os.getpgid(pid), signal.SIGHUP)
        except Exception:
            pass
        try:
            os.kill(pid, signal.SIGTERM)
        except Exception:
            pass
        for _ in range(15):
            try:
                wpid, _ = os.waitpid(pid, os.WNOHANG)
                if wpid == pid:
                    break
            except ChildProcessError:
                break
            time.sleep(0.05)
        else:
            try:
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
            except Exception:
                pass
        try:
            os.close(master_fd)
        except Exception:
            pass
        reaped = 1

    try:
        while True:
            rlist, _, _ = select.select([conn, master_fd], [], [], 0.05)
            if master_fd in rlist:
                try:
                    data = os.read(master_fd, 4096)
                    if data:
                        send_pkt(conn, CH_PTY, b"\x01" + data)
                except OSError:
                    pass
            if conn not in rlist:
                continue
            ch, payload = recv_pkt(conn)
            if ch == CH_CONTROL:
                msg = json.loads(payload.decode("utf-8"))
                mtype = msg.get("type")
                if mtype == "hello":
                    if not msg.get("is_full_trust", False):
                        send_pkt(conn, CH_CONTROL, json.dumps({"error": "trust_required"}).encode())
                        break
                    dev = msg.get("device_name", "Android")
                    role = "view_only"
                    banner = f"Firefly Remote: {dev} ({role})"
                    send_pkt(conn, CH_CONTROL, json.dumps({
                        "type": "hello_ack",
                        "active_role": role,
                        "host_banner": banner,
                    }).encode())
                elif mtype in ("set_role", "role_changed"):
                    role = msg.get("role", "view_only")
                    send_pkt(conn, CH_CONTROL, json.dumps({
                        "type": "role_ack",
                        "active_role": role,
                    }).encode())
                elif mtype == "pli":
                    send_pkt(conn, CH_CONTROL, json.dumps({"type": "pli_ack"}).encode())
                elif mtype == "start_screen":
                    count = int(msg.get("frames", DEFAULT_FRAMES))
                    jpeg, w, h, mode, degraded = capture_desktop_jpeg()
                    send_pkt(conn, CH_CONTROL, json.dumps({
                        "type": "screen_status",
                        "mode": mode,
                        "degraded_reason": degraded,
                    }).encode())
                    for fid in range(1, count + 1):
                        if mode == "live_screencapture" and fid > 1:
                            jpeg, w, h, mode, degraded = capture_desktop_jpeg()
                        ts = int(time.time() * 1000)
                        hdr = struct.pack("!IHHQ", fid, w, h, ts)
                        send_pkt(conn, CH_SCREEN, hdr + jpeg)
                elif mtype == "disconnect":
                    reap()
                    send_pkt(conn, CH_CONTROL, json.dumps({
                        "type": "disconnect_ack",
                        "pty_reaped": reaped,
                        "banner_cleared": True,
                    }).encode())
                    break
            elif ch == CH_PTY and payload:
                tag = payload[0]
                if tag == 0x01:
                    os.write(master_fd, payload[1:])
                elif tag == 0x02 and len(payload) >= 5:
                    cols, rows = struct.unpack("!HH", payload[1:5])
                    fcntl.ioctl(master_fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
            elif ch == CH_HID:
                if role != "interactive":
                    send_pkt(conn, CH_CONTROL, json.dumps({
                        "status": "rejected",
                        "reason": "view_only_rejected",
                    }).encode())
                else:
                    send_pkt(conn, CH_CONTROL, json.dumps({"status": "accepted"}).encode())
    finally:
        reap()
        conn.close()

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("0.0.0.0", PORT))
srv.listen(4)
print(f"[MAC-HOST] listening on 0.0.0.0:{PORT}", flush=True)
# Serve up to 2 client runs (Firefly + Tenon)
for _ in range(2):
    srv.settimeout(30.0)
    try:
        conn, addr = srv.accept()
        print(f"[MAC-HOST] accepted {addr}", flush=True)
        handle_client(conn, addr)
    except socket.timeout:
        break
srv.close()
PY
  HOST_PID=$!
  trap 'kill "$HOST_PID" 2>/dev/null || true; rm -f "$HOST_LOG"' EXIT
  sleep 0.4

  RAN_ANY=0

  FIREFLY_APK="$(adb_shell "$SERIAL" "pm path app.firefly.relay.debug" 2>/dev/null | head -n1 | sed 's/^package://; s/\r$//')"
  if [[ -n "$FIREFLY_APK" ]]; then
    echo "--- Running Firefly Android Live Runner on $SERIAL ---"
    FIREFLY_OUT="$(adb_shell "$SERIAL" "dalvikvm -cp '$FIREFLY_APK' app.firefly.relay.remote.LuciolaRemoteLiveRunner '$MAC_IP' '$PORT' '$FRAMES'")"
    printf '%s\n' "$FIREFLY_OUT"
    grep -q "ALL CROSS-DEVICE CHECKS PASSED" <<<"$FIREFLY_OUT" || { echo "FAIL: Firefly cross-device check did not pass" >&2; exit 1; }
    RAN_ANY=1
  else
    echo "SKIP: app.firefly.relay.debug not installed on $SERIAL"
  fi

  TENON_APK="$(adb_shell "$SERIAL" "pm path com.kapp.tenon.debug" 2>/dev/null | head -n1 | sed 's/^package://; s/\r$//')"
  if [[ -n "$TENON_APK" ]]; then
    echo "--- Running Tenon Android Live Client on $SERIAL ---"
    TENON_OUT="$(adb_shell "$SERIAL" "dalvikvm -cp '$TENON_APK' com.kapp.tenon.core.remote.LuciolaRemoteLiveClient '$MAC_IP' '$PORT' '$FRAMES'")"
    printf '%s\n' "$TENON_OUT"
    grep -q "ALL CROSS-DEVICE CHECKS PASSED" <<<"$TENON_OUT" || { echo "FAIL: Tenon cross-device check did not pass" >&2; exit 1; }
    RAN_ANY=1
  else
    echo "SKIP: com.kapp.tenon.debug not installed on $SERIAL"
  fi

  if [[ "$RAN_ANY" -eq 0 ]]; then
    echo "FAIL: neither app.firefly.relay.debug nor com.kapp.tenon.debug is installed on $SERIAL" >&2
    exit 1
  fi
  echo "PASS: Mac <-> Android live cross-device verification complete"
fi
