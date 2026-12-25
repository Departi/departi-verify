# departi-verify

Departi lets a person keep a record of where they were, day by day. Each entry in that record is sealed: once a day, Departi puts every new entry into one hash tree, signs the tree's root, has the root time-stamped, and publishes the signed root. This tool checks a person's entries against what was published, **without Departi**. It runs on your own computer, offline, and sends nothing anywhere.

It answers one question for each entry: is this the entry exactly as it was recorded, on the day it was sealed? It does not judge what the entries mean. It does not say how many days someone spent in a country, or whether any rule applies to them.

## What you need

1. **The export file or the proof file.** A signed export from Departi is a PDF with a file attached to it, `departi-export.json`: open the PDF's attachments in your PDF reader and save that file. The person can also download a bare proof file (`proofs.json`) from their account (`GET /v1/evidence/proofs`).
2. **The key history** (`keys.json`). Download it yourself from Departi's public anchor store, not from the person who gave you the proof file:
   `https://departi-anchor-roots.s3.fr-par.scw.cloud/v1/keys.json`
   This matters. A proof file could carry a forger's key with it, so the verifier only trusts the key history you pass it. If the proof file carries keys of its own, the report says whether they match yours.

## Two ways to run it

**The offline page.** Download `departi-verify.html` from the [latest release](../../releases/latest). Open it in a browser, choose the two files and press Check. The page's security policy forbids it from opening any connection, so the files never leave your computer. You can disconnect from the network before opening it.

**The command line** (Node.js 20 or later). Download `departi-verify.mjs` from the same release, then run:

```sh
node departi-verify.mjs departi-export.json keys.json
node departi-verify.mjs proofs.json keys.json
```

The exit code is 0 when every sealed entry checks, 1 when at least one does not, and 2 when a file cannot be read.

## A signed export

For `departi-export.json` the tool first checks the export itself, then every entry in it:

- **The export ID** printed on the PDF (it starts with `DX-`) is computed from the file's contents. The tool recomputes it; a changed file gives another ID.
- **The export signature**: Departi's export key, from the key history you downloaded, signed the file. The key must be an export key, not revoked, and valid on the day the export was issued.

The signature shows that Departi issued the file unchanged, including its summary, its coverage periods and its methodology statement. What makes an entry trustworthy is still the entry's own seal, checked line by line below. The export says it itself: Departi does not certify presence. This is a contemporaneous record with disclosed methodology.

## Reading the report

```
Departi entry proofs: 3 entries · 3 verified · 0 not yet anchored · 0 failed
Key history used: 5c1f…
OK   0b9f1c2e-… 2026-11-02T07:45:12.250Z LU · anchored 2026-11-02
Result: every anchored entry checks.
```

Each entry gets one line:

- **OK**: the entry checks for every day it was sealed on.
- **WAIT**: the entry is newer than the last daily seal. Ask for a new proof file in a day or two.
- **FAIL**: something does not match. The line names what: the entry and its salt don't give the leaf; the leaf's path doesn't lead to the day's root; the signature on the day doesn't verify; the signing key isn't in the key history, or is revoked; or the OpenTimestamps file is over a different digest.

A single changed character in an entry makes that entry fail, and the report names it.

## What is checked, step by step

For each entry, and for each day it was sealed on:

1. **The leaf.** The entry is serialized canonically (RFC 8785, restricted to the types an entry uses) and hashed with its 32-byte salt. The result must equal the leaf in the proof. The salt means nobody can guess an entry from its leaf.
2. **The Merkle path.** The leaf is folded with the 20 sibling hashes in the proof, where each node is `SHA-256(0x01 ‖ left ‖ right)`. The result must equal the day's root. Every day's tree has depth 20, padded with random leaves, so a root reveals nothing about how many entries there were that day.
3. **The day record.** Departi signs the day's root with ECDSA P-256 over the canonical serialization of the record (`departi-daily-root/1`). The signing key must be in the key history, its SHA-256 fingerprint must match, it must not be revoked, and it must have been valid when the root was time-stamped. A *retired* key's earlier signatures stay valid; a *revoked* key's do not.
4. **The OpenTimestamps file**, when the day has one. It must be a SHA-256 proof over the same root.

Two checks are left to standard tools, because those formats already have good independent verifiers:

- **The RFC 3161 time-stamp token** inside each day record (`token_der_b64`). Its message imprint is the root. Check it with any RFC 3161 tool, for example `openssl ts -verify -digest <root> -in token.der -token_in -CAfile <TSA chain>`. For a qualified time stamp, check the time-stamp authority on the EU Trusted List.
- **The Bitcoin attestation** in the OpenTimestamps file: `ots verify <file>.ots` with any OpenTimestamps client.

## Building from source

```sh
npm ci
npm test            # the end-to-end tests, on a synthetic day
npm run typecheck
npm run build       # writes verifier/dist/departi-verify.mjs and verifier/dist/departi-verify.html
```

The code uses Web Crypto only, so the command line and the page run the same checks. The files under `src/` are the ones Departi's own service uses to build the record. The test vectors in `test-vectors/` are made up. Each one gives its canonical form and leaf hash, so you can recompute them with any RFC 8785 implementation and SHA-256.

## File formats

- `departi-entry-proof/1`: one entry's proof. It holds the entry, its salt, its leaf, and per sealed day the signed day record, the leaf's position, its 20 siblings (hex) and the day's OpenTimestamps file (base64). See `src/entry-proof.ts`.
- `departi-daily-root/1`: the signed day record. See `src/daily-root.ts`.
- `departi-keys/1`: the key history, with each key's states over time. See `src/daily-root.ts`.
- `departi-entry/1`: an entry. See `src/entry.ts`.

## Reporting a problem

If a proof file you believe is genuine fails, or you find a flaw in these checks, write to security@departi.eu. Please don't open a public issue for a suspected flaw. See `SECURITY.md`.

## Licence

MIT. See `LICENSE`.
