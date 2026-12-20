// Checks a signed userscript document. Shared by the extension's service
// worker and the Node tests and tools: it uses only WebCrypto.
//
// A document, as served at the URL that's mounted:
//
//   {
//     "format": "signed-userscript/v1",
//     "payload": "<base64url of the payload's JSON bytes>",
//     "signatures": [{ "key": "<base64url Ed25519 public key>",
//                      "sig": "<base64url Ed25519 signature of those bytes>" }]
//   }
//
// The signature covers the payload's exact bytes, so there is no JSON
// canonicalization to get wrong. The payload:
//
//   {
//     "url": "https://…",          the URL it's meant to be mounted at
//     "name": "…", "version": "1.2.3" (free-form, for people),
//     "revision": 1734567890,      integer; must never go down (rollback)
//     "matches": ["https://example.com/*"], "excludeMatches": [],
//     "runAt": "document_idle",    document_start | document_end | document_idle
//     "world": "USER_SCRIPT",      USER_SCRIPT | MAIN
//     "allFrames": false,
//     "expires": "2027-01-01T00:00:00Z" (optional),
//     "code": "…"
//   }
//
// Any trusted authority's signature is enough, and it can sign anything:
// any site, any code, either world. Trust is all or nothing.
//
// An authority comes as a certificate, a file people install to trust it:
//
//   {
//     "format": "signed-userscript-authority/v1",
//     "certificate": "<base64url of the certificate's JSON bytes>",
//     "sig": "<base64url Ed25519 signature of those bytes by its own key>"
//   }
//
// The certificate:
//
//   {
//     "name": "Quine",             what it's called, shown to people
//     "key": "<base64url Ed25519 public key>",
//     "issued": "2026-12-19T00:00:00Z",
//     "expires": "2028-01-01T00:00:00Z" (optional; past it, not trusted),
//     "description": "…" (optional)
//   }
//
// Like a root certificate it's self-signed: the signature proves its name
// and dates came from whoever holds the key, so nobody can pass the key
// round under another name. It says nothing about whether to trust them.

export const FORMAT = 'signed-userscript/v1';
export const AUTHORITY_FORMAT = 'signed-userscript-authority/v1';

const RUN_AT = new Set(['document_start', 'document_end', 'document_idle']);
const WORLDS = new Set(['USER_SCRIPT', 'MAIN']);

export class VerifyError extends Error {
  constructor(message) {
    super(message);
    this.name = 'VerifyError';
  }
}

export function b64uDecode(s) {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]*$/.test(s)) {
    throw new VerifyError('not base64url');
  }
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

export function b64uEncode(bytes) {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** Checks an authority's public key is 32 raw Ed25519 bytes, base64url. */
export async function importAuthorityKey(key) {
  const raw = b64uDecode(key);
  if (raw.length !== 32) throw new VerifyError('an Ed25519 public key is 32 bytes');
  return crypto.subtle.importKey('raw', raw, { name: 'Ed25519' }, false, ['verify']);
}

/**
 * Checks an authority certificate (parsed JSON) and returns what it
 * certifies: { name, key, issued, expires?, description? }. Throws
 * VerifyError if it isn't one, its signature is wrong, or it has expired.
 */
export async function readAuthorityCertificate(doc, { now = new Date() } = {}) {
  if (!doc || typeof doc !== 'object') throw new VerifyError('not a JSON object');
  if (doc.format !== AUTHORITY_FORMAT) throw new VerifyError(`not an authority certificate (format isn't ${AUTHORITY_FORMAT})`);
  if (typeof doc.certificate !== 'string' || typeof doc.sig !== 'string') throw new VerifyError('no certificate or signature');
  const bytes = b64uDecode(doc.certificate);
  let cert;
  try {
    cert = JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    throw new VerifyError('the certificate is not JSON');
  }
  if (!cert || typeof cert !== 'object') throw new VerifyError('the certificate is not an object');
  if (typeof cert.name !== 'string' || !cert.name.trim()) throw new VerifyError('the certificate has no name');
  const publicKey = await importAuthorityKey(cert.key);
  if (!(await crypto.subtle.verify({ name: 'Ed25519' }, publicKey, b64uDecode(doc.sig), bytes))) {
    throw new VerifyError("the certificate's signature is not its own key's");
  }
  for (const k of ['issued', 'expires']) {
    if (cert[k] !== undefined && Number.isNaN(new Date(cert[k]).getTime())) throw new VerifyError(`${k} is not a date`);
  }
  if (cert.issued === undefined) throw new VerifyError('the certificate has no issued date');
  if (cert.description !== undefined && typeof cert.description !== 'string') throw new VerifyError('description is not text');
  if (cert.expires !== undefined && now >= new Date(cert.expires)) throw new VerifyError(`${cert.name}'s certificate expired ${cert.expires}`);
  const { name, key, issued, expires, description } = cert;
  return { name: name.trim(), key, issued, ...(expires ? { expires } : {}), ...(description ? { description } : {}) };
}

/** Whether a stored authority is trusted at `now`: not past its expiry. */
export function authorityCurrent(authority, now = new Date()) {
  return authority.expires === undefined || now < new Date(authority.expires);
}

/** A short, readable fingerprint of a public key: SHA-256, first 16 bytes. */
export async function fingerprint(key) {
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', b64uDecode(key)));
  return Array.from(hash.slice(0, 16), (b) => b.toString(16).padStart(2, '0').toUpperCase()).join(':');
}

/**
 * Verifies `doc` (parsed JSON) for mounting at `url`.
 *
 * authorities: [{ name, key, expires? }] (an expired one doesn't count);
 * minRevision: the last revision accepted for
 * this URL (rollback protection); now: a Date.
 *
 * Returns { payload, signedBy: [authority names] } or throws VerifyError.
 */
export async function verifyDocument(doc, { url, authorities, minRevision = 0, now = new Date() }) {
  if (!doc || typeof doc !== 'object') throw new VerifyError('not a JSON object');
  if (doc.format !== FORMAT) throw new VerifyError(`format isn't ${FORMAT}`);
  if (typeof doc.payload !== 'string') throw new VerifyError('no payload');
  if (!Array.isArray(doc.signatures)) throw new VerifyError('no signatures');

  const bytes = b64uDecode(doc.payload);
  const signedBy = [];
  for (const { key, sig } of doc.signatures) {
    const authority = authorities.find((a) => a.key === key && authorityCurrent(a, now));
    if (!authority) continue;
    let ok = false;
    try {
      const publicKey = await importAuthorityKey(key);
      ok = await crypto.subtle.verify({ name: 'Ed25519' }, publicKey, b64uDecode(sig), bytes);
    } catch {
      ok = false;
    }
    if (ok) signedBy.push(authority.name);
  }
  if (signedBy.length === 0) {
    throw new VerifyError('not signed by any trusted authority');
  }

  let payload;
  try {
    payload = JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    throw new VerifyError('the payload is not JSON');
  }
  checkPayload(payload);

  if (payload.url !== url) {
    throw new VerifyError(`signed for ${payload.url}, not ${url}`);
  }
  if (payload.revision < minRevision) {
    throw new VerifyError(`revision ${payload.revision} is older than ${minRevision} (rollback)`);
  }
  if (payload.expires !== undefined && now >= new Date(payload.expires)) {
    throw new VerifyError(`expired ${payload.expires}`);
  }
  return { payload, signedBy };
}

function checkPayload(p) {
  const fail = (m) => {
    throw new VerifyError(`payload: ${m}`);
  };
  if (!p || typeof p !== 'object') fail('not an object');
  if (typeof p.url !== 'string') fail('no url');
  if (typeof p.name !== 'string' || !p.name) fail('no name');
  if (!Number.isSafeInteger(p.revision) || p.revision < 0) fail('revision is not a whole number');
  if (!Array.isArray(p.matches) || p.matches.length === 0 || !p.matches.every((m) => typeof m === 'string')) {
    fail('matches must be a non-empty list of match patterns');
  }
  if (p.excludeMatches !== undefined && (!Array.isArray(p.excludeMatches) || !p.excludeMatches.every((m) => typeof m === 'string'))) {
    fail('excludeMatches must be a list of match patterns');
  }
  if (p.runAt !== undefined && !RUN_AT.has(p.runAt)) fail(`runAt must be one of ${[...RUN_AT].join(', ')}`);
  if (p.world !== undefined && !WORLDS.has(p.world)) fail(`world must be ${[...WORLDS].join(' or ')}`);
  if (p.allFrames !== undefined && typeof p.allFrames !== 'boolean') fail('allFrames must be true or false');
  if (p.expires !== undefined && Number.isNaN(new Date(p.expires).getTime())) fail('expires is not a date');
  if (typeof p.code !== 'string') fail('no code');
}

/** A stable script id for a mounted URL. */
export async function mountId(url) {
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(url)));
  return 'm_' + Array.from(hash.slice(0, 12), (b) => b.toString(16).padStart(2, '0')).join('');
}
