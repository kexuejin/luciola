// Integration test for the Node `LuciolaNode`, `NodeStream`, and WAN/Overlay helpers.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const luciola = require('../index.js');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function waitFor(pred, timeoutMs = 5000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (pred()) return true;
    await sleep(25);
  }
  return pred();
}

test('WAN & Overlay helpers match UniFFI contract', () => {
  const endpoint = luciola.defaultSignalingEndpoint();
  assert.ok(endpoint.startsWith('wss://'), `expected wss:// endpoint, got ${endpoint}`);

  const seamless = luciola.defaultSeamlessTransportPolicy();
  assert.equal(seamless.enableLan, true);
  assert.equal(seamless.enableOverlay, true);
  assert.equal(seamless.wan.enabled, true);
  assert.equal(seamless.wan.signalingEndpoint, endpoint);

  const lanOnly = luciola.defaultLanOnlyTransportPolicy();
  assert.equal(lanOnly.enableLan, true);
  assert.equal(lanOnly.enableOverlay, false);
  assert.equal(lanOnly.wan.enabled, false);

  const idA = luciola.generateDeviceIdentity();
  const idB = luciola.generateDeviceIdentity();
  const pskAB = luciola.deriveWanLinkPsk(idA.seed, idB.publicKey);
  const pskBA = luciola.deriveWanLinkPsk(idB.seed, idA.publicKey);
  assert.equal(pskAB.length, 32);
  assert.deepEqual(pskAB, pskBA, 'derived WAN link PSK must be symmetric');

  assert.ok(Array.isArray(luciola.overlayAddresses()));
  assert.ok(Array.isArray(luciola.overlayBroadcastAddresses()));
  assert.equal(typeof luciola.hasActiveOverlayNic(), 'boolean');
});

test('two LuciolaNode instances exchange messages and multiplexed NodeStream over loopback', async () => {
  const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'luciola-node-test-'));
  const dirA = path.join(tmpBase, 'a');
  const dirB = path.join(tmpBase, 'b');

  const eventsA = [];
  const eventsB = [];
  let serverStream = null;

  const fixedSeed = Buffer.alloc(32, 0x55);
  const expectedIdA = luciola.identityFromSeed(fixedSeed);

  const nodeA = await luciola.LuciolaNode.start(
    {
      product: 'NodeTest',
      deviceName: 'HomeMac',
      dataDir: dirA,
      identitySeed: fixedSeed,
      discoveryPort: 0,
      tcpPort: 0,
      transport: luciola.defaultLanOnlyTransportPolicy(),
    },
    (ev) => {
      eventsA.push(ev);
      if (ev.type === 'stream_opened') {
        serverStream = ev.stream;
      }
    },
  );
  assert.equal(nodeA.fingerprint(), expectedIdA.fingerprint);
  assert.ok(nodeA.tcpPort() > 0);

  const nodeB = await luciola.LuciolaNode.start(
    {
      product: 'NodeTest',
      deviceName: 'Phone',
      dataDir: dirB,
      discoveryPort: 0,
      tcpPort: 0,
      transport: luciola.defaultLanOnlyTransportPolicy(),
    },
    (ev) => {
      eventsB.push(ev);
    },
  );

  try {
    const fpA = nodeA.fingerprint();
    const fpB = nodeB.fingerprint();

    assert.equal(await nodeA.setTrust('Phone', nodeB.publicKey(), 'full'), fpB);
    assert.equal(await nodeB.setTrust('HomeMac', nodeA.publicKey(), 'full'), fpA);

    nodeB.addPeerAddresses(fpA, ['127.0.0.1'], [], nodeA.tcpPort());

    const route = await nodeB.send(fpA, Buffer.from('hello-node-js'));
    assert.equal(route, 'lan_direct');
    assert.equal(nodeB.peerRoute(fpA), 'lan_direct');

    assert.ok(
      await waitFor(() =>
        eventsA.some(
          (e) =>
            e.type === 'message' &&
            e.fingerprint === fpB &&
            e.route === 'lan_direct' &&
            e.payload.toString('utf8') === 'hello-node-js',
        ),
      ),
      'nodeA must receive message from nodeB',
    );

    const replyRoute = await nodeA.send(fpB, Buffer.from('pong-node-js'));
    assert.equal(replyRoute, 'lan_direct');
    assert.ok(
      await waitFor(() =>
        eventsB.some(
          (e) =>
            e.type === 'message' &&
            e.fingerprint === fpA &&
            e.payload.toString('utf8') === 'pong-node-js',
        ),
      ),
      'nodeB must receive reply from nodeA',
    );

    const peersB = await nodeB.peers();
    assert.equal(peersB.length, 1);
    assert.equal(peersB[0].fingerprint, fpA);
    assert.equal(peersB[0].connected, true);
    assert.equal(peersB[0].route, 'lan_direct');

    // Multiplexed duplex NodeStream roundtrip
    const clientStream = await nodeB.openStream(fpA, 'wire');
    assert.equal(clientStream.label(), 'wire');
    assert.equal(clientStream.isInitiator(), true);
    assert.equal(clientStream.peerFingerprint(), fpA);

    assert.ok(await waitFor(() => serverStream !== null, 5000), 'nodeA must accept stream_opened');
    assert.equal(serverStream.label(), 'wire');
    assert.equal(serverStream.isInitiator(), false);
    assert.equal(serverStream.peerFingerprint(), fpB);

    const big = Buffer.alloc(512 * 1024, 0xab);
    const writePromise = clientStream.write(big, 10_000).then(() => clientStream.shutdown());
    const received = [];
    for (;;) {
      const chunk = await serverStream.read(128 * 1024, 5_000);
      if (chunk === null) break;
      received.push(chunk);
    }
    await writePromise;
    assert.deepEqual(Buffer.concat(received), big);

    await serverStream.write(Buffer.from('stream-ack'), 5_000);
    await serverStream.shutdown();
    const ack = await clientStream.read(64, 5_000);
    assert.equal(ack?.toString('utf8'), 'stream-ack');

    // Revoke trust drops live route
    assert.equal(await nodeB.revokeTrust(fpA), true);
    assert.equal(nodeB.peerRoute(fpA), 'offline');
  } finally {
    await nodeA.shutdown();
    await nodeB.shutdown();
    fs.rmSync(tmpBase, { recursive: true, force: true });
  }
});
