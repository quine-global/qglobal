// The options page: lists and changes authorities and mounts through the
// background (background.js), which does all the work.

const $ = (id) => document.getElementById(id);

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

  const arows = authorities.map((a) =>
    el(
      'tr',
      {},
      el('td', { textContent: a.name }),
      el('td', {}, el('code', { textContent: a.key })),
      el(
        'td',
        {},
        button('Stop trusting', () => {
          if (!confirm(`Stop trusting ${a.name}? Scripts only it signed stop running.`)) return;
          act(() => call('removeAuthority', { key: a.key }), `Stopped trusting ${a.name}.`);
        }),
      ),
    ),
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

$('authority-form').addEventListener('submit', (e) => {
  e.preventDefault();
  const name = $('authority-name').value;
  const key = $('authority-key').value;
  act(async () => {
    await call('addAuthority', { name, key });
    $('authority-name').value = '';
    $('authority-key').value = '';
  }, `Trusting ${name.trim()}.`);
});

render().catch((e) => say(e.message, true));
