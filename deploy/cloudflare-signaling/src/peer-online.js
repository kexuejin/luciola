export function sendSafely(socket, payload) {
  if (!socket || socket.readyState !== 1) return false;
  try {
    socket.send(payload);
    return true;
  } catch {
    return false;
  }
}

/** Only the second join schedules a notifier; the first join's poll could otherwise duplicate it. */
export function shouldNotifyPeerOnline(existingSocketCount) {
  return existingSocketCount === 1;
}

/**
 * acceptWebSocket() does not make the new socket visible to getWebSockets()
 * until after the upgrade response is returned. Poll briefly after the response
 * instead of announcing peer_online inside fetch(), where the count is still 1.
 */
export async function notifyPeerOnlineWhenReady(ctx, attempts = 10, delayMs = 25) {
  for (let i = 0; i < attempts; i += 1) {
    const sockets = ctx.getWebSockets();
    if (sockets.length === 2) {
      for (const socket of sockets) {
        const other = sockets.find((candidate) => candidate !== socket);
        const otherPeer = other?.deserializeAttachment()?.peer || "";
        sendSafely(socket, JSON.stringify({ type: "peer_online", peer: otherPeer }));
      }
      return true;
    }
    if (i + 1 < attempts) {
      await new Promise((resolve) => setTimeout(resolve, delayMs));
    }
  }
  return false;
}
