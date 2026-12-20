#!/usr/bin/env node
// For authorities: make a signing key and its certificate, and sign
// userscripts into documents the extension can mount (src/verify.js
// describes the formats).
//
//   node tools/sign.mjs keygen <file> [--name <name>] [--expires <date>]
//                                     [--description <text>]
//       Writes <file>.key (the private key; keep it secret) and
//       <file>.authority.json, the certificate people install to trust
//       you: your name (--name, or <file>) and public key, signed by that
//       key.
//
//   node tools/sign.mjs certify --key <file>.key --name <name>
//                               [--expires <date>] [--description <text>]  > x.authority.json
//       A certificate for a key you already have: to renew one before it
//       expires, or to change its name or description. People who install
//       the newer one keep trusting the same key.
//
//   node tools/sign.mjs sign --key <name>.key --url <url> [--revision N]
//                            [--expires <date>] <script.user.js>  > out.json
//       Signs the script for mounting at <url>, which is where out.json must
//       be served. Name, version, matches, run-at and world come from the
//       script's ==UserScript== header (@name, @version, @match,
//       @exclude-match, @run-at, @inject-into page|content, @all-frames).
//       The revision defaults to the current time in seconds, so each
//       signing is newer than the last.
//
//   node tools/sign.mjs cosign --key <name>.key <doc.json>  > out.json
//       Adds another authority's signature to a signed document.

import { createPrivateKey, createPublicKey, generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { AUTHORITY_FORMAT, FORMAT, b64uDecode, b64uEncode } from '../src/verify.js';

const RUN_AT = {
  'document-start': 'document_start',
  'document-end': 'document_end',
  'document-idle': 'document_idle',
};

export function parseHeader(source) {
  const block = source.match(/\/\/\s*==UserScript==([\s\S]*?)\/\/\s*==\/UserScript==/);
  if (!block) throw new Error('no ==UserScript== header');
  const meta = {};
  for (const line of block[1].split('\n')) {
    const m = line.match(/^\s*\/\/\s*@([\w:-]+)(?:\s+(.*?))?\s*$/);
    if (m) (meta[m[1]] ??= []).push(m[2] ?? '');
  }
  return meta;
}

export function payloadFor(source, { url, revision, expires }) {
  const meta = parseHeader(source);
  const one = (k) => meta[k]?.[0];
  // Only @match: Chrome takes match patterns, not @include's globs.
  const matches = meta.match ?? [];
  if (!one('name')) throw new Error('the header needs @name');
  if (!matches.length) throw new Error('the header needs at least one @match');
  const runAt = one('run-at');
  if (runAt && !RUN_AT[runAt]) throw new Error(`@run-at ${runAt}: use ${Object.keys(RUN_AT).join(', ')}`);
  const inject = one('inject-into');
  if (inject && inject !== 'page' && inject !== 'content') throw new Error('@inject-into: use page or content');
  return {
    url,
    name: one('name'),
    version: one('version'),
    revision,
    matches,
    excludeMatches: meta['exclude-match'] ?? [],
    runAt: RUN_AT[runAt ?? 'document-idle'],
    world: inject === 'page' ? 'MAIN' : 'USER_SCRIPT',
    allFrames: meta['all-frames'] !== undefined,
    ...(expires ? { expires: new Date(expires).toISOString() } : {}),
    code: source,
  };
}

export function publicKeyOf(privateKey) {
  // A JWK's x is the raw 32-byte public key, already base64url.
  return createPublicKey(privateKey).export({ format: 'jwk' }).x;
}

export function signatureFor(bytes, privateKey) {
  return { key: publicKeyOf(privateKey), sig: b64uEncode(sign(null, bytes, privateKey)) };
}

export function signPayload(payload, privateKey) {
  const bytes = Buffer.from(JSON.stringify(payload));
  return { format: FORMAT, payload: b64uEncode(bytes), signatures: [signatureFor(bytes, privateKey)] };
}

export function certificateFor(privateKey, { name, issued = new Date(), expires, description }) {
  if (!name?.trim()) throw new Error('the certificate needs a name');
  const cert = {
    name: name.trim(),
    key: publicKeyOf(privateKey),
    issued: new Date(issued).toISOString(),
    ...(expires ? { expires: new Date(expires).toISOString() } : {}),
    ...(description ? { description } : {}),
  };
  const bytes = Buffer.from(JSON.stringify(cert));
  return { format: AUTHORITY_FORMAT, certificate: b64uEncode(bytes), sig: b64uEncode(sign(null, bytes, privateKey)) };
}

const json = (doc) => JSON.stringify(doc, null, 2) + '\n';

function readKey(path) {
  return createPrivateKey(readFileSync(path));
}

function main(argv) {
  const [command, ...rest] = argv;
  const { values, positionals } = parseArgs({
    args: rest,
    allowPositionals: true,
    options: {
      key: { type: 'string' },
      url: { type: 'string' },
      revision: { type: 'string' },
      expires: { type: 'string' },
      name: { type: 'string' },
      description: { type: 'string' },
    },
  });
  if (values.expires && Number.isNaN(new Date(values.expires).getTime())) throw new Error('--expires is not a date');
  if (command === 'keygen') {
    const [file] = positionals;
    if (!file || positionals.length !== 1) throw new Error('usage: keygen <file> [--name <name>] [--expires <date>] [--description <text>]');
    const { privateKey } = generateKeyPairSync('ed25519');
    const cert = certificateFor(privateKey, { name: values.name ?? file, expires: values.expires, description: values.description });
    writeFileSync(`${file}.key`, privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600, flag: 'wx' });
    writeFileSync(`${file}.authority.json`, json(cert), { flag: 'wx' });
    console.log(publicKeyOf(privateKey));
    console.error(`Wrote ${file}.key (keep it secret) and ${file}.authority.json, the certificate people install to trust you.`);
    return;
  }
  if (command === 'certify') {
    if (!values.key || !values.name || positionals.length) throw new Error('usage: certify --key <file>.key --name <name> [--expires <date>] [--description <text>]');
    const cert = certificateFor(readKey(values.key), { name: values.name, expires: values.expires, description: values.description });
    process.stdout.write(json(cert));
    return;
  }
  if (!values.key || positionals.length !== 1) throw new Error(`usage: see the top of ${import.meta.filename}`);
  const privateKey = readKey(values.key);
  if (command === 'sign') {
    if (!values.url) throw new Error('--url is needed: where the signed document will be served');
    const revision = values.revision ? Number(values.revision) : Math.floor(Date.now() / 1000);
    if (!Number.isSafeInteger(revision) || revision < 0) throw new Error('--revision must be a whole number');
    const payload = payloadFor(readFileSync(positionals[0], 'utf8'), { url: new URL(values.url).href, revision, expires: values.expires });
    process.stdout.write(json(signPayload(payload, privateKey)));
  } else if (command === 'cosign') {
    const doc = JSON.parse(readFileSync(positionals[0], 'utf8'));
    const signature = signatureFor(b64uDecode(doc.payload), privateKey);
    doc.signatures = [...doc.signatures.filter((s) => s.key !== signature.key), signature];
    process.stdout.write(json(doc));
  } else {
    throw new Error(`unknown command ${command}: keygen, certify, sign or cosign`);
  }
}

if (process.argv[1] && import.meta.filename === (await import('node:fs')).realpathSync(process.argv[1])) {
  try {
    main(process.argv.slice(2));
  } catch (e) {
    console.error(`sign.mjs: ${e.message}`);
    process.exit(1);
  }
}
