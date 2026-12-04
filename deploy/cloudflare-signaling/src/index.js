import { DurableObject } from "cloudflare:workers";
import {
  authPayload,
  currentEpoch,
  EPOCH_SECONDS,
  frameSize,
  KNOCK_TTL_MS,
  knockAuthPayload,
  MAILBOX_PENDING_MAX,
  mailboxAuthPayload,
  MAX_KNOCK_BYTES,
  MAX_MESSAGE_BYTES,
  nextJoinBudget,
  nextKnockBudget,
  nextMessageBudget,
  ROOM_TTL_MS,
  validateKnockParams,
  validateMailboxParams,
  validateParams,
  verifyEd25519,
} from "./auth.js";
import { notifyPeerOnlineWhenReady, sendSafely, shouldNotifyPeerOnline } from "./peer-online.js";

const KNOCK_PREFIX = "knock:";
const KNOCK_SEQ_KEY = "knockSeq";

/**
 * Frames that arrive while the room holds fewer than two sockets are stored
 * under this prefix (one storage key per frame, zero-padded sequence for
 * ordered replay) and delivered to the second peer on join.
 *
 * Without this, the first peer's handshake and candidate frames are forwarded
 * to nobody and lost: the responder then waits for a handshake that was sent
 * before it existed, and the initiator waits for a reply that never comes —
 * the rendezvous deadlocks, and hole punching can never even start because
 * neither side holds the other's candidates.
 */
const PENDING_PREFIX = "pend:";
const PENDING_SEQ_KEY = "pendSeq";
/** Storage bound for an unpaired socket; the client needs a handful of frames. */
const PENDING_MAX = 32;

/**
 * Cloudflare Worker for Luciola WAN rendezvous signalling.
 *
 * The Worker is a blind forwarder: it authenticates the Ed25519 handshake and
 * enforces shape / epoch / rate limits, but never sees candidate addresses or
 * transfer data — those are AES-256-GCM sealed under a PSK-derived key before
 * they leave the device.
 *
 * Trust model: room ids are HKDF-derived from the pairing PSK (unguessable),
 * every frame is authenticated end-to-end, and the Durable Object admits at
 * most two distinct peers. The signalling service therefore learns only the
 * room id, public keys and online times.
 */
export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // Liveness, plus which epoch this deployment is serving. Deliberately
    // tiny: the epoch is public metadata (it is derivable from the wall clock)
    // and nothing else about the deployment is exposed. The field-test and
    // deploy scripts use this to confirm they are talking to the Worker they
    // just deployed, and to check that its clock agrees with the client's.
    if (url.pathname === "/health") {
      const now = Date.now();
      return Response.json(
        {
          ok: true,
          service: "luciola-signaling",
          epoch: currentEpoch(now),
          epoch_seconds: EPOCH_SECONDS,
          mailbox: true,
          version: env.LUCIOLA_SIGNALING_VERSION ?? "dev",
        },
        { headers: { "cache-control": "no-store" } },
      );
    }

    if (url.pathname === "/mailbox") {
      const upgradeHeader = request.headers.get("Upgrade");
      if (!upgradeHeader || upgradeHeader.toLowerCase() !== "websocket") {
        return new Response("Expected WebSocket Upgrade header", { status: 426 });
      }
      const checked = validateMailboxParams(url.searchParams);
      if (!checked.ok) {
        return new Response(checked.message, { status: checked.status });
      }
      const { owner, nonce, epoch, sig } = checked.value;
      const payload = mailboxAuthPayload({ owner, epoch, nonce });
      if (!(await verifyEd25519(owner, payload, sig))) {
        return new Response("Unauthorized: invalid Ed25519 signature", { status: 401 });
      }
      const doId = env.RENDEZVOUS.idFromName(`mailbox:${owner}`);
      return env.RENDEZVOUS.get(doId).fetch(request);
    }

    if (url.pathname === "/knock") {
      if (request.method !== "POST") {
        return new Response("Method Not Allowed", { status: 405 });
      }
      const checked = validateKnockParams(url.searchParams);
      if (!checked.ok) {
        return new Response(checked.message, { status: checked.status });
      }
      const { to, from, nonce, epoch, sig } = checked.value;
      const payload = knockAuthPayload({ to, from, epoch, nonce });
      if (!(await verifyEd25519(from, payload, sig))) {
        return new Response("Unauthorized: invalid Ed25519 signature", { status: 401 });
      }
      const doId = env.RENDEZVOUS.idFromName(`mailbox:${to}`);
      return env.RENDEZVOUS.get(doId).fetch(request);
    }

    if (url.pathname !== "/ws") {
      return new Response("Luciola WAN Rendezvous Hub Active\n", {
        status: 200,
        headers: { "Content-Type": "text/plain" },
      });
    }

    const upgradeHeader = request.headers.get("Upgrade");
    if (!upgradeHeader || upgradeHeader.toLowerCase() !== "websocket") {
      return new Response("Expected WebSocket Upgrade header", { status: 426 });
    }

    const checked = validateParams(url.searchParams);
    if (!checked.ok) {
      return new Response(checked.message, { status: checked.status });
    }
    const { room, peer, nonce, epoch, sig } = checked.value;

    // Verify at the edge before invoking the Durable Object, so unauthenticated
    // traffic cannot create billable DO work. The signed payload includes the
    // room, the epoch, a fresh nonce and the presenting public key.
    const payload = authPayload({ room, epoch, nonce, peer });
    if (!(await verifyEd25519(peer, payload, sig))) {
      return new Response("Unauthorized: invalid Ed25519 signature", { status: 401 });
    }

    // `epoch` was validated against the current +/-1 window, so the name space
    // of Durable Objects an attacker can create is bounded.
    const doId = env.RENDEZVOUS.idFromName(`${room}:${epoch}`);
    return env.RENDEZVOUS.get(doId).fetch(request);
  },
};

/**
 * Forwarding and post-upgrade peer notification live in a separate module so
 * their behavior can be tested without the Cloudflare module loader.
 */

/**
 * RendezvousRoom Durable Object: hibernatable two-peer blind forwarding.
 */
export class RendezvousRoom extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.ctx = ctx;
    this.env = env;
  }

  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === "/mailbox") {
      return this.handleMailboxSubscribe(url);
    }
    if (url.pathname === "/knock") {
      return this.handleMailboxKnock(request, url);
    }
    const p = url.searchParams;
    const peer = p.get("peer");
    const epoch = p.get("epoch");
    const nonce = p.get("nonce");
    if (!peer || !epoch || !nonce) {
      return new Response("Missing authenticated query parameters", { status: 400 });
    }

    const now = Date.now();

    // Rate limit room joins so a valid key pair cannot spin up unbounded DO
    // work or churn connections for someone else's room.
    const join = nextJoinBudget(await this.ctx.storage.get("joinRate"), now);
    if (!join.allowed) {
      return new Response("Rate limited", { status: 429 });
    }
    await this.ctx.storage.put("joinRate", {
      minute: join.minute,
      count: join.count,
    });

    // Replay protection: a captured URL (valid signature, still inside the
    // epoch window) must not be usable a second time in this room.
    const replayKey = `nonce:${peer}:${nonce}`;
    if ((await this.ctx.storage.get(replayKey)) !== undefined) {
      return new Response("Unauthorized: nonce already used", { status: 401 });
    }
    await this.ctx.storage.put(replayKey, now);

    const sockets = this.ctx.getWebSockets();
    const notifyPeer = shouldNotifyPeerOnline(sockets.length);
    if (sockets.length >= 2) {
      return new Response("Room is full (max 2 peers)", { status: 409 });
    }
    for (const ws of sockets) {
      const att = ws.deserializeAttachment();
      if (att && att.peer === peer) {
        return new Response("Duplicate peer connection rejected", { status: 409 });
      }
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);

    this.ctx.acceptWebSocket(server);
    server.serializeAttachment({
      peer,
      epoch: Number(epoch),
      joinedAt: now,
      windowSec: Math.floor(now / 1000),
      windowCount: 0,
    });

    // Deliver everything the first peer sent before this join (handshake,
    // candidates), in original order, then drop the buffer. The frames were
    // forwarded to nobody at the time they arrived.
    const pending = await this.ctx.storage.list({ prefix: PENDING_PREFIX });
    if (pending.size > 0) {
      for (const message of pending.values()) {
        sendSafely(server, message);
      }
      await this.ctx.storage.delete([...pending.keys()]);
      await this.ctx.storage.delete(PENDING_SEQ_KEY);
    }

    // Bound room lifetime: expired rooms and their replay/rate state are wiped.
    await this.ctx.storage.setAlarm(now + ROOM_TTL_MS);

    // Tell the client which epoch this deployment is serving. Room ids embed
    // the epoch, so a peer whose clock sits on the other side of a boundary
    // would otherwise wait in a room nobody else joins. The value is public
    // metadata (the request URL already carries the client's own epoch) and
    // carries no key material.
    const response = new Response(null, {
      status: 101,
      webSocket: client,
      headers: { "x-luciola-epoch": String(currentEpoch(now)) },
    });
    if (notifyPeer) {
      this.ctx.waitUntil(notifyPeerOnlineWhenReady(this.ctx));
    }
    return response;
  }

  async handleMailboxSubscribe(url) {
    const p = url.searchParams;
    const owner = p.get("owner");
    const epoch = p.get("epoch");
    const nonce = p.get("nonce");
    if (!owner || !epoch || !nonce) {
      return new Response("Missing authenticated query parameters", { status: 400 });
    }

    const now = Date.now();
    const join = nextJoinBudget(await this.ctx.storage.get("joinRate"), now);
    if (!join.allowed) {
      return new Response("Rate limited", { status: 429 });
    }
    await this.ctx.storage.put("joinRate", { minute: join.minute, count: join.count });

    const replayKey = `nonce:mb:${owner}:${nonce}`;
    if ((await this.ctx.storage.get(replayKey)) !== undefined) {
      return new Response("Unauthorized: nonce already used", { status: 401 });
    }
    await this.ctx.storage.put(replayKey, now);

    // Replace any stale half-open standby WebSocket for this owner.
    for (const existing of this.ctx.getWebSockets()) {
      try {
        existing.close(1000, "replaced by newer mailbox session");
      } catch {
        // Ignore already-closed sockets.
      }
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    this.ctx.acceptWebSocket(server);
    server.serializeAttachment({
      kind: "mailbox",
      owner,
      epoch: Number(epoch),
      joinedAt: now,
      windowSec: Math.floor(now / 1000),
      windowCount: 0,
    });

    // Deliver unexpired queued knocks that arrived while the owner was reconnecting.
    const queued = await this.ctx.storage.list({ prefix: KNOCK_PREFIX });
    if (queued.size > 0) {
      for (const item of queued.values()) {
        if (item && typeof item.expiresAt === "number" && item.expiresAt > now && item.envelope) {
          sendSafely(server, item.envelope);
        }
      }
      await this.ctx.storage.delete([...queued.keys()]);
      await this.ctx.storage.delete(KNOCK_SEQ_KEY);
    }

    await this.ctx.storage.setAlarm(now + ROOM_TTL_MS);
    return new Response(null, {
      status: 101,
      webSocket: client,
      headers: { "x-luciola-epoch": String(currentEpoch(now)) },
    });
  }

  async handleMailboxKnock(request, url) {
    const p = url.searchParams;
    const to = p.get("to");
    const from = p.get("from");
    const epoch = p.get("epoch");
    const nonce = p.get("nonce");
    if (!to || !from || !epoch || !nonce) {
      return new Response("Missing authenticated query parameters", { status: 400 });
    }

    const now = Date.now();
    const budget = nextKnockBudget(await this.ctx.storage.get("knockRate"), now);
    if (!budget.allowed) {
      return new Response("Rate limited", { status: 429 });
    }
    await this.ctx.storage.put("knockRate", { minute: budget.minute, count: budget.count });

    const replayKey = `nonce:knock:${from}:${nonce}`;
    if ((await this.ctx.storage.get(replayKey)) !== undefined) {
      return new Response("Unauthorized: nonce already used", { status: 401 });
    }
    await this.ctx.storage.put(replayKey, now);

    const body = await request.text();
    const size = frameSize(body);
    if (size === 0 || size > MAX_KNOCK_BYTES) {
      return new Response("Invalid knock payload size", { status: 400 });
    }

    // Blind envelope: the Worker never decrypts or inspects `payload`.
    const envelope = JSON.stringify({
      type: "knock",
      from,
      epoch: Number(epoch),
      nonce,
      payload: body,
    });

    const sockets = this.ctx.getWebSockets();
    let delivered = false;
    for (const ws of sockets) {
      const att = ws.deserializeAttachment();
      if (att && att.kind === "mailbox" && att.owner === to) {
        if (sendSafely(ws, envelope)) {
          delivered = true;
        }
      }
    }

    await this.ctx.storage.setAlarm(now + ROOM_TTL_MS);

    if (delivered) {
      return Response.json(
        { delivered: true, queued: false, epoch: currentEpoch(now) },
        {
          status: 200,
          headers: {
            "cache-control": "no-store",
            "x-luciola-epoch": String(currentEpoch(now)),
          },
        },
      );
    }

    // Owner is temporarily disconnected: queue briefly so a reconnecting host
    // picks up the wakeup immediately upon subscribing.
    const existing = await this.ctx.storage.list({ prefix: KNOCK_PREFIX });
    const expiredKeys = [];
    const liveKeys = [];
    for (const [k, v] of existing.entries()) {
      if (!v || typeof v.expiresAt !== "number" || v.expiresAt <= now) {
        expiredKeys.push(k);
      } else {
        liveKeys.push(k);
      }
    }
    if (expiredKeys.length > 0) {
      await this.ctx.storage.delete(expiredKeys);
    }
    if (liveKeys.length >= MAILBOX_PENDING_MAX) {
      const drop = liveKeys.slice(0, liveKeys.length - MAILBOX_PENDING_MAX + 1);
      await this.ctx.storage.delete(drop);
    }
    const seq = ((await this.ctx.storage.get(KNOCK_SEQ_KEY)) ?? 0) + 1;
    await this.ctx.storage.put(KNOCK_SEQ_KEY, seq);
    await this.ctx.storage.put(`${KNOCK_PREFIX}${String(seq).padStart(12, "0")}`, {
      envelope,
      expiresAt: now + KNOCK_TTL_MS,
    });

    return Response.json(
      { delivered: false, queued: true, epoch: currentEpoch(now) },
      {
        status: 202,
        headers: {
          "cache-control": "no-store",
          "x-luciola-epoch": String(currentEpoch(now)),
        },
      },
    );
  }

  async webSocketMessage(ws, message) {
    // Cap before forwarding: a peer must not be able to push unbounded bytes
    // through the relay. 32 KiB matches the Rust client's receive cap.
    if (frameSize(message) > MAX_MESSAGE_BYTES) {
      ws.close(1009, "frame too large");
      return;
    }

    const att = ws.deserializeAttachment() ?? {};
    const budget = nextMessageBudget(att, Date.now());
    if (!budget.allowed) {
      ws.close(1008, "message rate limit exceeded");
      return;
    }
    ws.serializeAttachment({
      ...att,
      windowSec: budget.windowSec,
      windowCount: budget.windowCount,
    });

    // Standby mailbox sockets only receive knocks; answer optional app pings.
    if (att.kind === "mailbox") {
      if (typeof message === "string" && message.includes('"ping"')) {
        sendSafely(ws, JSON.stringify({ type: "pong", epoch: currentEpoch() }));
      }
      return;
    }

    // No second socket yet: keep the frame for replay instead of dropping it
    // on the floor. Still rate-limited and size-capped above, and bounded in
    // count so an unpaired socket cannot grow storage unboundedly.
    if (this.ctx.getWebSockets().length < 2) {
      const seq = ((await this.ctx.storage.get(PENDING_SEQ_KEY)) ?? 0) + 1;
      if (seq > PENDING_MAX) {
        ws.close(1013, "too many frames before the peer joined");
        return;
      }
      await this.ctx.storage.put(PENDING_SEQ_KEY, seq);
      await this.ctx.storage.put(`${PENDING_PREFIX}${String(seq).padStart(12, "0")}`, message);
      return;
    }

    // Opaque blind forwarding: never parse candidate or relay frames.
    for (const other of this.ctx.getWebSockets()) {
      if (other !== ws) {
        sendSafely(other, message);
      }
    }
  }

  async webSocketClose(ws) {
    const att = ws.deserializeAttachment();
    if (att && att.kind === "mailbox") {
      return;
    }
    const peer = att?.peer || "unknown";
    for (const other of this.ctx.getWebSockets()) {
      if (other !== ws) {
        sendSafely(other, JSON.stringify({ type: "peer_offline", peer }));
      }
    }
    // A room that emptied before the second peer ever joined has nobody left
    // to replay its buffered frames to; a rejoining peer re-sends its own
    // handshake under a fresh nonce, so stale frames would only confuse it.
    const remaining = this.ctx.getWebSockets().filter((s) => s !== ws);
    if (remaining.length === 0) {
      const stale = await this.ctx.storage.list({ prefix: PENDING_PREFIX });
      if (stale.size > 0) {
        await this.ctx.storage.delete([...stale.keys()]);
        await this.ctx.storage.delete(PENDING_SEQ_KEY);
      }
    }
  }

  async webSocketError(ws) {
    ws.close(1011, "WebSocket error");
  }

  async alarm() {
    for (const ws of this.ctx.getWebSockets()) {
      ws.close(1000, "Room session expired");
    }
    await this.ctx.storage.deleteAll();
  }
}
