import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { test } from 'node:test';
import { certificateFor, payloadFor, publicKeyOf, signPayload, signatureFor } from '../tools/sign.mjs';
import { VerifyError, b64uDecode, b64uEncode, fingerprint, mountId, readAuthorityCertificate, verifyDocument } from '../src/verify.js';

const URL_ = 'https://scripts.example/hello.signed.json';
const SCRIPT = `// ==UserScript==
// @name        Hello
// @version     1.2.0
// @match       https://forge.example/*
// @exclude-match https://forge.example/admin/*
// @run-at      document-start
// @inject-into page
// ==/UserScript==
console.log('hello');
`;

const alice = generateKeyPairSync('ed25519').privateKey;
const mallory = generateKeyPairSync('ed25519').privateKey;
const trusted = [{ name: 'Alice', key: publicKeyOf(alice) }];

const signed = (overrides = {}, key = alice) =>
  signPayload({ ...payloadFor(SCRIPT, { url: URL_, revision: 10 }), ...overrides }, key);

test('takes the userscript header into the payload', () => {
  const p = payloadFor(SCRIPT, { url: URL_, revision: 10 });
  assert.equal(p.name, 'Hello');
  assert.equal(p.version, '1.2.0');
  assert.deepEqual(p.matches, ['https://forge.example/*']);
  assert.deepEqual(p.excludeMatches, ['https://forge.example/admin/*']);
  assert.equal(p.runAt, 'document_start');
  assert.equal(p.world, 'MAIN');
  assert.equal(p.code, SCRIPT);
});

test('a trusted signature verifies', async () => {
  const { payload, signedBy } = await verifyDocument(signed(), { url: URL_, authorities: trusted });
  assert.equal(payload.name, 'Hello');
  assert.deepEqual(signedBy, ['Alice']);
});

test("an untrusted key's signature does not", async () => {
  await assert.rejects(verifyDocument(signed({}, mallory), { url: URL_, authorities: trusted }), /not signed by any trusted authority/);
});

test('removing the authority stops it verifying', async () => {
  await assert.rejects(verifyDocument(signed(), { url: URL_, authorities: [] }), VerifyError);
});

test('a changed payload does not verify', async () => {
  const doc = signed();
  const p = JSON.parse(new TextDecoder().decode(b64uDecode(doc.payload)));
  p.code = 'stealCookies()';
  doc.payload = b64uEncode(new TextEncoder().encode(JSON.stringify(p)));
  await assert.rejects(verifyDocument(doc, { url: URL_, authorities: trusted }), /not signed/);
});

test("a trusted key listed with someone else's signature does not count", async () => {
  const doc = signed({}, mallory);
  doc.signatures[0].key = publicKeyOf(alice);
  await assert.rejects(verifyDocument(doc, { url: URL_, authorities: trusted }), /not signed/);
});

test('a document signed for another URL is refused', async () => {
  await assert.rejects(
    verifyDocument(signed(), { url: 'https://evil.example/hello.signed.json', authorities: trusted }),
    /signed for https:\/\/scripts.example/,
  );
});

test('an older revision is refused (rollback)', async () => {
  await assert.rejects(verifyDocument(signed(), { url: URL_, authorities: trusted, minRevision: 11 }), /rollback/);
  await verifyDocument(signed(), { url: URL_, authorities: trusted, minRevision: 10 });
});

test('an expired document is refused', async () => {
  const doc = signed({ expires: '2026-01-01T00:00:00.000Z' });
  await assert.rejects(verifyDocument(doc, { url: URL_, authorities: trusted, now: new Date('2026-06-01') }), /expired/);
  await verifyDocument(doc, { url: URL_, authorities: trusted, now: new Date('2025-06-01') });
});

test('one trusted signature among several is enough', async () => {
  const doc = signed({}, mallory);
  const bytes = b64uDecode(doc.payload);
  doc.signatures.push(signatureFor(bytes, alice));
  const { signedBy } = await verifyDocument(doc, { url: URL_, authorities: trusted });
  assert.deepEqual(signedBy, ['Alice']);
});

test('a signed payload must still be well formed', async () => {
  await assert.rejects(verifyDocument(signed({ matches: [] }), { url: URL_, authorities: trusted }), /matches/);
  await assert.rejects(verifyDocument(signed({ world: 'ISOLATED' }), { url: URL_, authorities: trusted }), /world/);
  await assert.rejects(verifyDocument(signed({ revision: 1.5 }), { url: URL_, authorities: trusted }), /revision/);
});

test('mount ids are stable per URL', async () => {
  assert.equal(await mountId(URL_), await mountId(URL_));
  assert.notEqual(await mountId(URL_), await mountId(URL_ + '?x'));
  assert.match(await mountId(URL_), /^m_[0-9a-f]{24}$/);
});

test('an authority certificate names its key', async () => {
  const doc = certificateFor(alice, { name: ' Alice ', description: 'Alice Ltd', issued: '2026-01-01', expires: '2099-01-01' });
  assert.deepEqual(await readAuthorityCertificate(doc), {
    name: 'Alice',
    key: publicKeyOf(alice),
    issued: '2026-01-01T00:00:00.000Z',
    expires: '2099-01-01T00:00:00.000Z',
    description: 'Alice Ltd',
  });
});

test('a certificate changed after signing is refused', async () => {
  const doc = certificateFor(alice, { name: 'Alice' });
  const cert = JSON.parse(new TextDecoder().decode(b64uDecode(doc.certificate)));
  const forged = { ...doc, certificate: b64uEncode(new TextEncoder().encode(JSON.stringify({ ...cert, name: 'Bank' }))) };
  await assert.rejects(readAuthorityCertificate(forged), /signature/);
});

test("a certificate signed by a key other than its own is refused", async () => {
  const doc = certificateFor(alice, { name: 'Alice' });
  const bytes = b64uDecode(doc.certificate);
  const { sig } = signatureFor(bytes, mallory);
  await assert.rejects(readAuthorityCertificate({ ...doc, sig }), /signature/);
});

test('an expired certificate is refused', async () => {
  const doc = certificateFor(alice, { name: 'Alice', issued: '2020-01-01', expires: '2021-01-01' });
  await assert.rejects(readAuthorityCertificate(doc), /expired/);
});

test('a script document is not a certificate', async () => {
  await assert.rejects(readAuthorityCertificate(signed()), VerifyError);
});

test("an expired authority's signature no longer counts", async () => {
  const expired = [{ name: 'Alice', key: publicKeyOf(alice), issued: '2020-01-01', expires: '2021-01-01' }];
  await assert.rejects(verifyDocument(signed(), { url: URL_, authorities: expired }), /not signed by any trusted/);
  const current = [{ ...expired[0], expires: '2099-01-01' }];
  assert.deepEqual((await verifyDocument(signed(), { url: URL_, authorities: current })).signedBy, ['Alice']);
});

test('fingerprints are 16 hex bytes', async () => {
  assert.match(await fingerprint(publicKeyOf(alice)), /^([0-9A-F]{2}:){15}[0-9A-F]{2}$/);
});
