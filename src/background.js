// The extension's background (Chrome's service worker, Firefox's event
// page): keeps the trusted authorities and the mounted URLs in
// chrome.storage.local, and the registered user scripts in step with them.
// The options page talks to it with runtime messages.
//
// Stored:
//   authorities: [{ name, key }]
//   mounts: { [url]: { doc, revision, signedBy, name, version, error,
//                      trustError, checkedAt, active } }
//
// error: why the last refresh failed (the last good document still runs).
// trustError: why the stored document no longer verifies (not running).
//
// `doc` is the last document that verified, kept so scripts survive a
// restart or a failed refresh, and so removing an authority can be checked
// without the network.

import { VerifyError, importAuthorityKey, mountId, verifyDocument } from './verify.js';

const REFRESH_MINUTES = 6 * 60;
const MAX_DOCUMENT_BYTES = 5 * 1024 * 1024;

async function load() {
  const { authorities = [], mounts = {} } = await chrome.storage.local.get(['authorities', 'mounts']);
  return { authorities, mounts };
}

const save = (state) => chrome.storage.local.set(state);

/**
 * Whether user scripts may run: in Chrome, the user turned on "Allow User
 * Scripts" for this extension; in Firefox, granted its optional userScripts
 * permission (until then chrome.userScripts doesn't exist).
 */
async function userScriptsAvailable() {
  try {
    await chrome.userScripts.getScripts();
    return true;
  } catch {
    return false;
  }
}

async function register(url, payload) {
  const script = {
    id: await mountId(url),
    matches: payload.matches,
    excludeMatches: payload.excludeMatches ?? [],
    js: [{ code: payload.code }],
    runAt: payload.runAt ?? 'document_idle',
    world: payload.world ?? 'USER_SCRIPT',
    allFrames: payload.allFrames ?? false,
  };
  const existing = await chrome.userScripts.getScripts({ ids: [script.id] });
  if (existing.length) await chrome.userScripts.update([script]);
  else await chrome.userScripts.register([script]);
}

async function unregister(url) {
  const id = await mountId(url);
  const existing = await chrome.userScripts.getScripts({ ids: [id] });
  if (existing.length) await chrome.userScripts.unregister({ ids: [id] });
}

/**
 * Re-checks every mount's stored document against the authorities as they
 * are now, without the network, and registers or unregisters to match.
 * Also drops scripts left registered for URLs that aren't mounted.
 */
async function reconcileNow() {
  const state = await load();
  if (!(await userScriptsAvailable())) {
    for (const m of Object.values(state.mounts)) m.active = false;
    await save({ mounts: state.mounts });
    return;
  }
  const wanted = new Set();
  for (const [url, m] of Object.entries(state.mounts)) {
    if (!m.doc) continue;
    try {
      // minRevision is what this document already is: only the signature,
      // the URL and the expiry can have changed.
      const { payload, signedBy } = await verifyDocument(m.doc, {
        url,
        authorities: state.authorities,
        minRevision: m.revision,
      });
      await register(url, payload);
      wanted.add(await mountId(url));
      Object.assign(m, { signedBy, active: true, trustError: undefined });
    } catch (e) {
      Object.assign(m, { active: false, trustError: String(e.message ?? e) });
    }
  }
  const stale = (await chrome.userScripts.getScripts()).map((s) => s.id).filter((id) => !wanted.has(id));
  if (stale.length) await chrome.userScripts.unregister({ ids: stale });
  await save({ mounts: state.mounts });
}

// One at a time: two at once could both find a script unregistered and
// both register it.
let reconciling = Promise.resolve();
function reconcile() {
  reconciling = reconciling.then(reconcileNow, reconcileNow);
  return reconciling;
}

/**
 * Fetches `url`, verifies it and, if it's good, stores and registers it.
 * A failed check keeps the last good document running, and records why.
 */
async function refresh(url) {
  const state = await load();
  const m = state.mounts[url] ?? (state.mounts[url] = { revision: 0 });
  m.checkedAt = new Date().toISOString();
  try {
    const res = await fetch(url, { cache: 'no-store', credentials: 'omit', redirect: 'follow' });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const text = await res.text();
    if (text.length > MAX_DOCUMENT_BYTES) throw new Error('document larger than 5 MB');
    let doc;
    try {
      doc = JSON.parse(text);
    } catch {
      throw new VerifyError('not JSON');
    }
    const { payload, signedBy } = await verifyDocument(doc, {
      url,
      authorities: state.authorities,
      minRevision: m.revision,
    });
    if (await userScriptsAvailable()) await register(url, payload);
    Object.assign(m, {
      doc,
      revision: payload.revision,
      name: payload.name,
      version: payload.version,
      matches: payload.matches,
      world: payload.world ?? 'USER_SCRIPT',
      signedBy,
      active: await userScriptsAvailable(),
      error: undefined,
    });
  } catch (e) {
    m.error = String(e.message ?? e);
  }
  await save({ mounts: state.mounts });
  return m;
}

async function refreshAll() {
  const { mounts } = await load();
  for (const url of Object.keys(mounts)) await refresh(url);
}

function checkUrl(url) {
  const u = new URL(url);
  if (u.protocol !== 'https:' && u.protocol !== 'http:') throw new Error('only http(s) URLs can be mounted');
  return u.href;
}

const handlers = {
  async reconcile() {
    await reconcile();
  },
  async status() {
    return { ...(await load()), userScripts: await userScriptsAvailable() };
  },
  async addAuthority({ name, key }) {
    name = String(name ?? '').trim();
    key = String(key ?? '').trim();
    if (!name) throw new Error('give the authority a name');
    await importAuthorityKey(key);
    const state = await load();
    if (state.authorities.some((a) => a.key === key)) throw new Error('that key is already trusted');
    state.authorities.push({ name, key });
    await save({ authorities: state.authorities });
    await reconcile();
  },
  async removeAuthority({ key }) {
    const state = await load();
    state.authorities = state.authorities.filter((a) => a.key !== key);
    await save({ authorities: state.authorities });
    await reconcile();
  },
  async mount({ url }) {
    url = checkUrl(url);
    const m = await refresh(url);
    if (!m.doc) {
      // Never verified: don't keep a mount that was never good.
      const state = await load();
      delete state.mounts[url];
      await save({ mounts: state.mounts });
      throw new Error(m.error);
    }
    return m;
  },
  async unmount({ url }) {
    const state = await load();
    delete state.mounts[url];
    await save({ mounts: state.mounts });
    if (await userScriptsAvailable()) await unregister(url);
  },
  async refresh({ url }) {
    if (url) await refresh(url);
    else await refreshAll();
    await reconcile();
  },
};

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  // Only our own pages: content scripts and other extensions can't reach
  // this (no externally_connectable), but check anyway.
  if (sender.id !== chrome.runtime.id || !sender.url?.startsWith(chrome.runtime.getURL(''))) return;
  const handler = handlers[msg?.type];
  if (!handler) return;
  handler(msg)
    .then((value) => reply({ ok: true, value }))
    .catch((e) => reply({ ok: false, error: String(e.message ?? e) }));
  return true;
});

chrome.runtime.onInstalled.addListener(async () => {
  await chrome.alarms.create('refresh', { periodInMinutes: REFRESH_MINUTES });
  await reconcile();
});
chrome.runtime.onStartup.addListener(reconcile);
// Firefox: the userScripts permission granted or taken back (on the
// options page, or in about:addons).
chrome.permissions.onAdded.addListener(reconcile);
chrome.permissions.onRemoved.addListener(reconcile);
chrome.alarms.onAlarm.addListener(async (a) => {
  if (a.name !== 'refresh') return;
  await refreshAll();
  await reconcile();
});
chrome.action.onClicked.addListener(() => chrome.runtime.openOptionsPage());
