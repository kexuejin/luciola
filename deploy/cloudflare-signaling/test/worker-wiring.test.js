import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const source = await readFile(new URL('../src/index.js', import.meta.url), 'utf8');

test('RendezvousRoom wires the post-upgrade notifier exactly once for the second join', () => {
  assert.match(source, /const notifyPeer = shouldNotifyPeerOnline\(sockets\.length\);/);
  assert.match(source, /if \(notifyPeer\) \{\s*this\.ctx\.waitUntil\(notifyPeerOnlineWhenReady\(this\.ctx\)\);\s*\}/);
});
