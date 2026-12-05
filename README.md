# BIX -- Business Identity Exchange

One small file that says who a company is, for the people and programs that have to
invoice it or pay it.

A `.bix` file carries the legal name, address, tax numbers, register entry, bank
accounts, the e-invoice address and the right contacts. It travels as a mail
attachment or inside a PDF. It can be signed, so the receiver can check that it
comes from the company's own domain and that nobody changed it on the way.

It is a cross of a vCard, the party data of an e-invoice (EN 16931), a company
imprint and a trust check.

## Why

- Master data is typed by hand from mail footers and PDFs. For e-invoices it must be exact, or the invoice bounces.
- "Our bank details have changed" in a forged mail is the standard invoice fraud. A signed file from the company's own domain, held against the one already on record, catches it.

## What is here

| Path | Content |
|---|---|
| `spec/BIX-1.0.md` | The format. Read this first. |
| `spec/bix-1.0.schema.json` | JSON Schema of a file. |
| `spec/mapping.md` | Each member against EN 16931 and vCard. |
| `examples/` | A GmbH, a sole trader, a town: unsigned, signed, tampered, and a genuine and a forged change of bank details. |
| `tool/` | The reference implementation in TypeScript and the `bix` command. |
| `test/` | Test vectors, the tests, and a second implementation in Python. |

## The file in short

```json
{
  "bix": "1.0",
  "payload": { "meta": {}, "entity": {}, "einvoice": {}, "payment": {}, "contacts": [], "channels": {}, "trust": {}, "ext": {} },
  "signatures": []
}
```

- JSON inside, `.bix` outside.
- The content hash is SHA-256 over the payload in canonical JSON (RFC 8785).
- The default file name is the company name plus the first eight digits of that hash: `Muster-GmbH-211df962.bix`. Signing does not change it.
- Signatures are Ed25519. The company publishes its public key at `https://<domain>/.well-known/bix-keys.json`, or in a DNS TXT record.
- A check ends in one of four results: valid and confirmed by the domain, valid with an unknown key, unsigned, invalid.

## The tool

Needs Node 22.18 or later. No build step.

```
npm install
node tool/bin/bix.mjs help

bix new                                   # asks for the data, writes Firma-xxxxxxxx.bix
bix keygen --domain firma.de              # writes firma.de.bixkey -- keep it secret
bix keys --key firma.de.bixkey            # the bix-keys.json to put on the web server
bix sign Firma-xxxxxxxx.bix --key firma.de.bixkey
bix verify Firma-xxxxxxxx.bix             # looks the key up and judges the file
bix verify new.bix --held old.bix         # also warns about changed bank details
bix attach Firma-xxxxxxxx.bix rechnung.pdf
bix extract rechnung.bix.pdf
bix vcard Firma-xxxxxxxx.bix
```

## Tests

```
npm test          # the TypeScript tests, then the Python cross-check
npm run typecheck
npm run build:spec   # rewrites the schema, the examples and the vectors from their sources
```

The keys in `examples/` and `test/vectors.json` are public test keys. A signature
made with them proves nothing.

## Licence

The specification, schema, mapping and examples: CC BY 4.0. The tool and the tests:
MIT. See `LICENSE`. Anyone may implement the format.

## Status

Draft 1, 05.12.2026. No media type registered yet. Comments are welcome as issues.
