# GlobalOS

A Chrome and Firefox extension that **mounts URLs**: each URL serves a
userscript signed by an authority, and the extension runs it if you trust
that authority.

**Trust is all or nothing.** A trusted authority can sign any script, for
any site, in the page's own world or the isolated one. The extension checks
*who* signed a script, never *what* it does. Trust only keys whose owners
you'd let run code in your browser.

## Using it

Install it from [quine-store](https://forge.in.quineglobal.com/quine-global/quine-store),
which packs, signs and serves both editions; or, to try a checkout:

- **Chrome** 138 or later: `chrome://extensions` → **Developer mode** →
  **Load unpacked** → this folder.
- **Firefox** 140 or later: `npm run firefox`, then `about:debugging` →
  **This Firefox** → **Load Temporary Add-on…** →
  `dist/firefox/manifest.json` (gone when Firefox quits).

Then:

1. Let it run user scripts. Each browser runs code an extension didn't ship
   with only through its userScripts API, and only once you allow it:
   - Chrome: turn on **Allow User Scripts** in the extension's **Details**;
   - Firefox: click **Allow user scripts…** on its page (or turn on the
     permission in `about:addons` → GlobalOS → **Permissions**).
2. Click the toolbar icon. Under **Trusted authorities**, install an
   authority's certificate (`*.authority.json`) from its URL or as a file.
   You'll see its name and fingerprint before it's trusted: check the
   fingerprint with whoever gave it to you.
3. Under **Mounts**, enter a URL. If it serves a document signed for that
   URL by an authority you trust, the script runs on the sites it names.

Mounts are checked for updates every 6 hours, and on **Check**.

## What it checks

`src/verify.js` describes the format. A mounted document has to:

- carry a valid Ed25519 signature from at least one trusted authority, over
  the payload's exact bytes;
- be signed for the URL it's mounted at, so a signed script can't be served
  from somewhere else and run there under another name;
- have a revision no lower than the last one accepted for that URL, so an
  old (say, vulnerable) version can't be served again;
- not be past its `expires` date, if it has one.

What happens when something changes:

| Change | Result |
|---|---|
| An update fails any check, or can't be fetched | The last good version keeps running, and the error shows |
| You stop trusting an authority | Scripts that only it signed stop at once |
| An authority's certificate expires | Its signatures stop counting at the next check |
| You install a newer certificate for the same key | It replaces the old one (a renewal, or a new name) |
| A stored document expires | It stops at the next check |

## Authority certificates

An authority is installed from its certificate, which works like a root
certificate: a name, a public key, an issued date and optionally an expiry
date and description, signed by that same key. The self-signature means
nobody can pass the key around under another name. It doesn't make anyone
trustworthy: installing the certificate is what does that. Authorities
added before certificates existed (a name and a pasted key) keep working,
and show as *added by key*.

## For authorities

```sh
node tools/sign.mjs keygen quine --name Quine --expires 2028-01-01 \
  --description "Quine Global"              # writes quine.key and quine.authority.json
node tools/sign.mjs certify --key quine.key --name Quine \
  --expires 2029-01-01 > quine.authority.json  # renew: a newer certificate, same key
node tools/sign.mjs sign --key quine.key \
  --url https://example.com/hello.signed.json hello.user.js > hello.signed.json
node tools/sign.mjs cosign --key bob.key hello.signed.json > both.json
```

Publish `quine.authority.json` where people can install it, and hand out
its fingerprint (GlobalOS shows it) by another route so they can check it.

Serve the output at exactly the `--url` you signed for. `sign` reads
these from the script's `==UserScript==` header:

- `@name`, `@version`;
- `@match` and `@exclude-match` (match patterns: the userScripts API
  takes no `@include` globs);
- `@run-at`;
- `@inject-into page` for the page's own world, where the default is
  the browser's isolated user-script world;
- `@all-frames`.

The revision defaults to the time in seconds, so every signing is newer
than the last. Keep `.key` files secret: anyone holding one can run code in
every browser that trusts it.

## Firefox

One source tree, two manifests. `manifest.json` is Chrome's;
`manifest.firefox.json` is a JSON merge patch (RFC 7386: objects merge,
`null` deletes) that turns it into Firefox's:

- a background script (an event page) where Chrome has a service worker;
- `userScripts` as an optional permission, which Firefox insists on and
  the options page asks for;
- the add-on ID, `globalos@quineglobal.com`. It's permanent: Firefox
  sees a different ID as a different add-on.

`permissions` is replaced, not merged: change one, change both.
`npm run firefox` applies the patch into `dist/firefox`; quine-store
applies the same one when it packs the `.xpi`.

## Development

```sh
npm test          # Node 22+; verification and signing, no browser
npm run firefox   # the Firefox edition, in dist/firefox
npx web-ext lint -s dist/firefox
```

The extension itself (`src/background.js`, `src/options.*`) has no
automated tests: load it to try it. (`web-ext lint` warns that
`userScripts.register` isn't in MV3: its data is out of date; Firefox
has had it since 136.)
