# Signed Userscripts

A Chrome extension that **mounts URLs**: each URL serves a userscript signed
by an authority, and the extension runs it if you trust that authority.

**Trust is all or nothing.** A trusted authority can sign any script, for
any site, in the page's own world or the isolated one. The extension checks
*who* signed a script, never *what* it does. Trust only keys whose owners
you'd let run code in your browser.

## Using it

1. Load the extension: `chrome://extensions` → **Developer mode** → **Load
   unpacked** → this folder. Chrome 138 or later.
2. Turn on **Allow User Scripts** in its **Details**. Chrome runs code an
   extension didn't ship with only through its userScripts API, and only
   with this switch on.
3. Click the toolbar icon. Under **Trusted authorities**, add an
   authority's name and public key.
4. Under **Mounts**, enter a URL. If it serves a document signed for that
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
| A stored document expires | It stops at the next check |

## For authorities

```sh
node tools/sign.mjs keygen alice            # writes alice.key, prints the public key
node tools/sign.mjs sign --key alice.key \
  --url https://example.com/hello.signed.json hello.user.js > hello.signed.json
node tools/sign.mjs cosign --key bob.key hello.signed.json > both.json
```

Serve the output at exactly the `--url` you signed for. `sign` reads
these from the script's `==UserScript==` header:

- `@name`, `@version`;
- `@match` and `@exclude-match` (match patterns: Chrome takes no
  `@include` globs);
- `@run-at`;
- `@inject-into page` for the page's own world, where the default is
  Chrome's isolated user-script world;
- `@all-frames`.

The revision defaults to the time in seconds, so every signing is newer
than the last. Keep `.key` files secret: anyone holding one can run code in
every browser that trusts it.

## Development

```sh
npm test    # Node 22+; verification and signing, no browser
```

The extension itself (`src/background.js`, `src/options.*`) has no
automated tests: load it unpacked to try it.
