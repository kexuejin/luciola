import test from 'node:test';
import assert from 'node:assert/strict';

const { notifyPeerOnlineWhenReady, shouldNotifyPeerOnline } = await import('../src/peer-online.js');

function socket(peer) {
  return {
    readyState: 1,
    sent: [],
    send(payload) { this.sent.push(payload); },
    deserializeAttachment() { return { peer }; },
  };
}

test('only the second join schedules a peer_online notifier', () => {
  assert.equal(shouldNotifyPeerOnline(0), false);
  assert.equal(shouldNotifyPeerOnline(1), true);
  assert.equal(shouldNotifyPeerOnline(2), false);
});

test('peer_online waits until the accepted socket is visible after upgrade', async () => {
  const first = socket('peer-a');
  const second = socket('peer-b');
  let reads = 0;
  const ctx = {
    getWebSockets() {
      reads += 1;
      return reads < 3 ? [first] : [first, second];
    },
  };

  assert.equal(await notifyPeerOnlineWhenReady(ctx, 5, 1), true);
  assert.deepEqual(first.sent.map(JSON.parse), [{ type: 'peer_online', peer: 'peer-b' }]);
  assert.deepEqual(second.sent.map(JSON.parse), [{ type: 'peer_online', peer: 'peer-a' }]);
});

test('peer_online notification is bounded when the second peer never arrives', async () => {
  const first = socket('peer-a');
  let reads = 0;
  const ctx = {
    getWebSockets() {
      reads += 1;
      return [first];
    },
  };

  assert.equal(await notifyPeerOnlineWhenReady(ctx, 3, 1), false);
  assert.equal(reads, 3);
  assert.deepEqual(first.sent, []);
});
