// The options page: lists and changes authorities and mounts through the
// background (background.js), which does all the work.

import { authorityCurrent, fingerprint, readAuthorityCertificate } from './verify.js';

const $ = (id) => document.getElementById(id);
const day = (d) => new Date(d).toLocaleDateString();

async function call(type, args = {}) {
  const r = await chrome.runtime.sendMessage({ type, ...args });
  if (!r?.ok) throw new Error(r?.error ?? 'no answer from the extension');
  return r.value;
}

function say(text, bad = false) {
  $('message').textContent = text;
  $('message').className = bad ? 'bad' : 'good';
}

async function act(fn, done) {
  try {
    await fn();
    if (done) say(done);
  } catch (e) {
    say(e.message, true);
  }
  await render();
}

function el(tag, props = {}, ...children) {
  const e = Object.assign(document.createElement(tag), props);
  e.append(...children);
  return e;
}

function button(label, onclick) {
  return el('button', { type: 'button', textContent: label, onclick });
}

async function render() {
  const { authorities, mounts, userScripts } = await call('status');
  $('userscripts-off').hidden = userScripts;
  $('userscripts-chrome').hidden = askForUserScripts;
  $('userscripts-firefox').hidden = !askForUserScripts;

  const rows = Object.entries(mounts).map(([url, m]) => {
    const status = [];
    if (m.trustError) status.push(el('div', { className: 'bad', textContent: `Not running: ${m.trustError}` }));
    else if (m.active) status.push(el('div', { className: 'good', textContent: `Running, revision ${m.revision}` }));
    else status.push(el('div', { className: 'muted', textContent: 'Waiting for user scripts to be allowed' }));
    if (m.error) status.push(el('div', { className: 'bad', textContent: `Last check failed: ${m.error}` }));
    if (m.checkedAt) status.push(el('div', { className: 'muted', textContent: `Checked ${new Date(m.checkedAt).toLocaleString()}` }));
    return el(
      'tr',
      {},
      el(
        'td',
        {},
        el('strong', { textContent: m.name ?? '(unnamed)' }),
        m.version ? ` ${m.version}` : '',
        el('div', {}, el('code', { textContent: url })),
        el('div', { className: 'muted', textContent: `${(m.matches ?? []).join(', ')}${m.world === 'MAIN' ? ' · page world' : ''}` }),
      ),
      el('td', { textContent: (m.signedBy ?? []).join(', ') }),
      el('td', {}, ...status),
      el(
        'td',
        {},
        button('Check', () => act(() => call('refresh', { url }), 'Checked.')),
        ' ',
        button('Unmount', () => act(() => call('unmount', { url }), 'Unmounted.')),
      ),
    );
  });
  $('mounts').replaceChildren(...(rows.length ? rows : [el('tr', {}, el('td', { colSpan: 4, className: 'empty', textContent: 'Nothing mounted.' }))]));

  const arows = await Promise.all(
    authorities.map(async (a) => {
      const current = authorityCurrent(a);
      let valid;
      if (!a.issued) valid = el('div', { className: 'muted', textContent: 'No certificate: added by key' });
      else if (!current) valid = el('div', { className: 'bad', textContent: `Expired ${day(a.expires)}: not trusted` });
      else valid = el('div', { textContent: a.expires ? `${day(a.issued)} to ${day(a.expires)}` : `Since ${day(a.issued)}, no expiry` });
      return el(
        'tr',
        {},
        el(
          'td',
          {},
          el('strong', { textContent: a.name }),
          a.description ? el('div', { className: 'muted', textContent: a.description }) : '',
          el('div', { className: 'fp', textContent: await fingerprint(a.key) }),
          el('details', {}, el('summary', { textContent: 'Public key' }), el('code', { textContent: a.key })),
        ),
        el('td', {}, valid, a.installedAt ? el('div', { className: 'muted', textContent: `Installed ${day(a.installedAt)}` }) : ''),
        el(
          'td',
          {},
          button('Stop trusting', () => {
            if (!confirm(`Stop trusting ${a.name}? Scripts only it signed stop running.`)) return;
            act(() => call('removeAuthority', { key: a.key }), `Stopped trusting ${a.name}.`);
          }),
        ),
      );
    }),
  );
  $('authorities').replaceChildren(...(arows.length ? arows : [el('tr', {}, el('td', { colSpan: 3, className: 'empty', textContent: 'No authorities: nothing can be mounted yet.' }))]));
}

$('mount-form').addEventListener('submit', (e) => {
  e.preventDefault();
  const url = $('mount-url').value.trim();
  act(async () => {
    const m = await call('mount', { url });
    $('mount-url').value = '';
    say(`Mounted ${m.name}, signed by ${m.signedBy.join(', ')}.`);
  });
});

// Firefox makes userScripts an optional permission, asked for from a click
// (permissions.request must be called before anything is awaited); Chrome
// has its "Allow User Scripts" switch instead.
const askForUserScripts = chrome.runtime.getManifest().optional_permissions?.includes('userScripts') ?? false;
$('allow-userscripts').addEventListener('click', () =>
  act(async () => {
    const granted = await chrome.permissions.request({ permissions: ['userScripts'] });
    if (!granted) throw new Error('User scripts are still off: nothing mounted can run.');
    await call('reconcile');
  }, 'User scripts allowed.'),
);

$('refresh-all').addEventListener('click', () => act(() => call('refresh'), 'Checked every mount.'));

/** Shows what a certificate certifies and, if the user agrees, installs it. */
async function install(certificate) {
  const cert = await readAuthorityCertificate(certificate);
  // Say so before asking, rather than after: the background checks again.
  const { authorities } = await call('status');
  const have = authorities.find((a) => a.key === cert.key);
  if (have?.issued && new Date(cert.issued) <= new Date(have.issued)) {
    throw new Error(`${have.name} is already installed, with a certificate no older than this one.`);
  }
  const lines = [
    ...(have ? [`This renews ${have.name}'s certificate (same key).`] : []),
    `Trust ${cert.name}?`,
    ...(cert.description ? [cert.description] : []),
    `Fingerprint: ${await fingerprint(cert.key)}`,
    cert.expires ? `Valid until ${day(cert.expires)}.` : 'No expiry.',
    '',
    'A trusted authority can sign scripts that run anything on any site. Trust it only if you would let it run code in your browser.',
  ];
  if (!confirm(lines.join('\n'))) return say('Not installed.');
  const r = await call('addAuthority', { certificate });
  say(r.replaced ? `Updated ${r.name}'s certificate.` : `Trusting ${r.name}.`);
}

$('authority-url-form').addEventListener('submit', (e) => {
  e.preventDefault();
  act(async () => {
    await install(await call('fetchAuthority', { url: $('authority-url').value.trim() }));
    $('authority-url').value = '';
  });
});

$('authority-file-button').addEventListener('click', () => $('authority-file').click());
$('authority-file').addEventListener('change', () => {
  const file = $('authority-file').files[0];
  $('authority-file').value = '';
  if (!file) return;
  act(async () => {
    let doc;
    try {
      doc = JSON.parse(await file.text());
    } catch {
      throw new Error(`${file.name} is not an authority certificate (not JSON)`);
    }
    await install(doc);
  });
});

render().catch((e) => say(e.message, true));
