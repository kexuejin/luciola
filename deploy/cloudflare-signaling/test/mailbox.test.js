import test from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import {
  currentEpoch,
  knockAuthPayload,
  mailboxAuthPayload,
  MAX_KNOCKS_PER_MINUTE,
  nextKnockBudget,
  validateKnockParams,
  validateMailboxParams,
  verifyEd25519,
} from "../src/auth.js";

const subtle = webcrypto.subtle;

function toHex(buf) {
  return Buffer.from(buf).toString("hex");
}

async function generateEd25519() {
  const kp = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const rawPub = new Uint8Array(await subtle.exportKey("raw", kp.publicKey));
  return { pubHex: toHex(rawPub), privateKey: kp.privateKey };
}

test("mailbox params and Ed25519 signature validate cleanly", async () => {
  const { pubHex, privateKey } = await generateEd25519();
  const epoch = String(currentEpoch());
  const nonce = "11".repeat(16);
  const payload = mailboxAuthPayload({ owner: pubHex, epoch, nonce });
  const sig = toHex(await subtle.sign({ name: "Ed25519" }, privateKey, payload));

  const params = new URLSearchParams({ owner: pubHex, nonce, epoch, sig });
  const checked = validateMailboxParams(params);
  assert.equal(checked.ok, true);
  assert.equal(await verifyEd25519(pubHex, payload, sig, subtle), true);

  // Tampered nonce must fail verification.
  const tampered = mailboxAuthPayload({ owner: pubHex, epoch, nonce: "22".repeat(16) });
  assert.equal(await verifyEd25519(pubHex, tampered, sig, subtle), false);
});

test("knock params reject self-knock and verify sender Ed25519 signature", async () => {
  const sender = await generateEd25519();
  const receiver = await generateEd25519();
  const epoch = String(currentEpoch());
  const nonce = "ab".repeat(16);

  // Self-knock rejected before crypto.
  const selfParams = new URLSearchParams({
    to: sender.pubHex,
    from: sender.pubHex,
    nonce,
    epoch,
    sig: "00".repeat(64),
  });
  const selfChecked = validateKnockParams(selfParams);
  assert.equal(selfChecked.ok, false);
  assert.match(selfChecked.message, /cannot knock self/);

  const payload = knockAuthPayload({ to: receiver.pubHex, from: sender.pubHex, epoch, nonce });
  const sig = toHex(await subtle.sign({ name: "Ed25519" }, sender.privateKey, payload));
  const okParams = new URLSearchParams({
    to: receiver.pubHex,
    from: sender.pubHex,
    nonce,
    epoch,
    sig,
  });
  assert.equal(validateKnockParams(okParams).ok, true);
  assert.equal(await verifyEd25519(sender.pubHex, payload, sig, subtle), true);
  assert.equal(await verifyEd25519(receiver.pubHex, payload, sig, subtle), false);
});

test("knock rate budget caps per minute and resets on next minute", () => {
  let state = null;
  const t0 = 1_700_000_040_000;
  for (let i = 0; i < MAX_KNOCKS_PER_MINUTE; i++) {
    const b = nextKnockBudget(state, t0);
    assert.equal(b.allowed, true);
    state = { minute: b.minute, count: b.count };
  }
  assert.equal(nextKnockBudget(state, t0).allowed, false);
  assert.equal(nextKnockBudget(state, t0 + 60_000).allowed, true);
});
