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

export const FORMAT = 'signed-userscript/v1';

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
 * Verifies `doc` (parsed JSON) for mounting at `url`.
 *
 * authorities: [{ name, key }]; minRevision: the last revision accepted for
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
    const authority = authorities.find((a) => a.key === key);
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
