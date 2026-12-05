# BIX 1.0 -- Business Identity Exchange

Status: draft 1, 05.12.2026. Licence: CC BY 4.0.

A BIX file holds what one company must know about another to invoice it, to pay it
and to reach the right desk: legal name, address, tax numbers, register entry, bank
accounts, the e-invoice address, contacts. The file can be signed, so the receiver
can check where it comes from and that nobody changed it.

The words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## 1. The file

1. A BIX file is one JSON object (RFC 8259), encoded as UTF-8.
2. The file name ends in `.bix`.
3. The media type is `application/vnd.taktwert.bix+json`. This is provisional until a type is registered.
4. A file SHOULD NOT be larger than 256 KB. A reader MAY refuse a larger one.
5. A writer MUST NOT write a byte order mark. A reader MUST accept one.
6. An object MUST NOT have two members with the same name.

The object has three members:

| Member | Required | Content |
|---|---|---|
| `bix` | yes | The version, `"1.0"`. |
| `payload` | yes | The data. Section 3. |
| `signatures` | no | A list of signatures over the payload. Section 5. |

```json
{
  "bix": "1.0",
  "payload": {
    "meta": { "issued": "2026-12-05", "revision": 1 },
    "entity": {
      "name": "Muster GmbH",
      "address": { "line1": "Musterstraße 12", "postCode": "10115", "city": "Berlin", "country": "DE" },
      "vatId": "DE123456789"
    },
    "payment": { "accounts": [{ "iban": "DE89370400440532013000" }] }
  }
}
```

### 1.1 Versions

A later version 1.x only adds members. A reader of 1.0 MUST read a 1.x file by the
rules of 1.0 and MUST ignore members it does not know. Unknown members stay part of
the hash. A reader MUST refuse a file whose version does not start with `1.`.

## 2. Canonical form, hash and file name

### 2.1 Canonical form

The canonical form of the payload is its JSON Canonicalization Scheme form
(RFC 8785), with one limit: BIX knows no fractions.

- Object members are sorted by name, comparing UTF-16 code units.
- No white space between tokens.
- Strings are written as ECMAScript `JSON.stringify` writes them: `"` and `\` are
  escaped with a backslash; U+0008, U+0009, U+000A, U+000C and U+000D are written
  `\b`, `\t`, `\n`, `\f`, `\r`; the other characters below U+0020 are written
  `\u00xx` with lower-case hex digits; every other character is written as itself.
- Numbers are whole numbers from -(2^53 - 1) to 2^53 - 1, written in decimal with
  no leading zero, no plus sign and no exponent.
- `true`, `false` and `null` are written as such.

A payload that holds a fraction, or a number outside that range, has no canonical
form and is not a BIX payload. Amounts and other values that need a fraction are
written as strings.

All strings in the payload, member names included, MUST be in Unicode Normalization
Form C and MUST NOT hold control characters other than line feed, carriage return
and tab. So two files that look the same hash the same.

### 2.2 Content hash

The content hash is SHA-256 over the UTF-8 bytes of the canonical form of the
payload, written as 64 lower-case hex digits.

The hash covers the payload only. It does not cover `bix` and it does not cover
`signatures`. Adding, removing or replacing a signature never changes the hash.

### 2.3 Default file name

The default file name is

```
<name>-<first eight digits of the content hash>.bix
```

`<name>` is made from `payload.entity.name` in this order:

1. Normalise to NFC.
2. Replace `ä ö ü Ä Ö Ü ß æ Æ ø Ø œ Œ ł Ł đ Đ` with `ae oe ue Ae Oe Ue ss ae Ae o O oe Oe l L d D`.
3. Normalise to NFKD and drop the combining marks U+0300 to U+036F.
4. Replace every run of characters other than `A-Z a-z 0-9` with one hyphen.
5. Drop hyphens at both ends, cut to 60 characters, drop a hyphen at the end.
6. If nothing is left, use `bix`.

Example: `Müller & Söhne GmbH` with hash `3fa91c07...` gives
`Mueller-Soehne-GmbH-3fa91c07.bix`.

The eight digits are a label for people: they tell two versions apart at a glance.
They are not a security check. Software MUST compare the full hash. A file MAY carry
any name; the name is never trusted.

## 3. The payload

Only `meta` and `entity` are required. A member that has no value is left out; empty
strings and empty lists are not allowed. The exact lengths and patterns are in
`bix-1.0.schema.json`, which is part of this specification. `mapping.md` gives the
EN 16931 business term and the vCard property for each member.

### 3.1 `meta`

| Member | Required | Content |
|---|---|---|
| `issued` | yes | The day the company issued this revision, `YYYY-MM-DD`. |
| `revision` | yes | A whole number from 1 to 99999999. Each new file of the same company has a higher one. A writer MAY use the issue day as the number (`20261205`). |
| `validUntil` | no | The last day the company stands by this data, `YYYY-MM-DD`. |
| `supersedes` | no | The content hash of the revision this one replaces. |
| `language` | no | The language of free text in the file, such as `de` or `de-AT`. |

### 3.2 `entity`

| Member | Required | Content |
|---|---|---|
| `name` | yes | The full legal name, as registered. |
| `tradingName` | no | The name the company trades under, if different. |
| `legalForm` | no | Such as `GmbH`, `e.K.`, `Einzelunternehmen`. |
| `address` | yes | `line1` (street and number or post box), `line2`, `line3`, `postCode`, `city`, `subdivision`, `country` (ISO 3166-1 alpha-2, upper case). `line1`, `city` and `country` are required. |
| `vatId` | no | The VAT identification number with its country prefix, no spaces: `DE123456789`. |
| `taxNumber` | no | The national tax number, as the tax office writes it. |
| `businessId` | no | The German Wirtschafts-Identifikationsnummer, or the like in other countries. |
| `register` | no | `court` and `number` of the commercial register entry. `number` is required. |
| `smallBusiness` | no | `true` if the company charges no VAT as a small business (in Germany § 19 UStG). |
| `legalNotice` | no | The legal line of the company: seat, managing directors, chamber. |
| `representatives` | no | The people who may act for the company. |
| `ids` | no | Further identifiers, each `scheme` and `id`. Known schemes: `GLN`, `LEI`, `EORI`, `DUNS`. |

### 3.3 `einvoice`

`receive` says how the company wants to get invoices. `send` says what it sends.

| Member | Content |
|---|---|
| `receive.formats` | What the company can take in. Known values: `xrechnung-ubl`, `xrechnung-cii`, `zugferd-en16931`, `zugferd-extended`, `zugferd-basic`, `factur-x-en16931`, `peppol-bis-3`, `ebinterface`, `fatturapa`, `pdf`. Other values are allowed; a reader ignores those it does not know. |
| `receive.email` | The mailbox for incoming e-invoices. |
| `receive.peppolId` | The Peppol participant ID: four digits of the scheme, a colon, the ID. `0204:04011000-1234512345-06`. |
| `receive.leitwegId` | The German Leitweg-ID of a public buyer. |
| `receive.buyerReference` | The reference the company wants to see on every invoice to it. |
| `receive.note` | One sentence for the person who writes the invoice. |
| `send.formats` | The formats of the invoices the company sends. Same values. |

### 3.4 `payment`

| Member | Content |
|---|---|
| `accounts` | Bank accounts. Each: `iban` (required; upper case, no spaces, check digits valid), `bic`, `holder`, `bank`, `currency` (ISO 4217), `purpose` (what the account is for), `default`. |
| `creditorId` | The SEPA creditor identifier. |
| `termsDays` | The payment term the company asks for on its invoices, in days. |

At most one account has `default: true`. An IBAN appears once. If no account is the
default, the first one is.

### 3.5 `contacts`

A list of desks or people. Each has a `role`, and should have at least one way to reach it.

| Member | Content |
|---|---|
| `role` | One of `invoicing` (questions about invoices the company sent), `payables` (invoices to the company), `receivables` (payments to the company), `purchasing`, `sales`, `management`, `privacy`, `support`, `general`, `other`. |
| `name` | A person or a desk. |
| `email` | |
| `phone` | International form with `+`: `+49 30 1234567-20`. |
| `languages` | Languages the contact works in. |

A named person is personal data. A writer SHOULD prefer role mailboxes
(`buchhaltung@...`) to names, and MUST only name a person who knows about it.
Section 9.

### 3.6 `channels`

`website`, `email`, `phone`, `fax` of the company as a whole.

### 3.7 `trust`

| Member | Content |
|---|---|
| `domain` | The domain the company signs with. Lower case; an international name in its `xn--` form. |
| `evidence` | Pointers to public records a person can check: each `type` (known: `register`, `vies`, `lei`, `imprint`), and `url`, `id` or both. |

The payload never says where keys are. Keys are found from the signing domain
alone (section 6). A URL in the file that pointed to keys would let a forger point
to his own.

### 3.8 `ext`

Vendor extensions. Each member name starts with a reversed domain name of the
vendor, such as `de.taktwert.kundennummer`. The value is any JSON without fractions.
A reader ignores extensions it does not know. They are hashed and signed like the
rest.

## 4. Well-formed files

A file is well formed if it follows sections 1 to 3 and, for each signature, the
form in section 5.1. A reader MUST refuse a file that is not well formed and MUST
NOT take data from it.

## 5. Signatures

### 5.1 Form

`signatures` is a list of at most 16 entries. Each entry:

| Member | Content |
|---|---|
| `alg` | `Ed25519` (RFC 8032, pure Ed25519). |
| `domain` | The domain that vouches for the file. Lower case. |
| `kid` | The key ID: the first 16 hex digits of SHA-256 over the 32 bytes of the public key. |
| `key` | The public key, 32 bytes, base64url without padding (43 characters). |
| `at` | When the signature was made, UTC: `2026-12-05T10:00:00Z`. |
| `sig` | The signature, 64 bytes, base64url without padding (86 characters). |

All six are required.

### 5.2 What is signed

The signed message is the bytes of `BIX1`, one line feed (U+000A), and then the
canonical form (section 2.1) of this object:

```json
{ "alg": "...", "at": "...", "domain": "...", "hash": "<content hash>", "key": "...", "kid": "..." }
```

So a signature binds the payload, the domain, the key and the time. A signature
copied under another domain name does not hold.

### 5.3 A signature holds

A signature holds if `alg` is `Ed25519`, `kid` is the key ID of `key`, and `sig`
is a valid Ed25519 signature of the signed message under `key`.

That a signature holds says only that the holder of that key signed this payload.
Whether the key belongs to the domain is section 6.

### 5.4 Several signatures

A file MAY carry several signatures: of the company under two keys while it changes
keys, or of others who vouch for the data, such as a tax adviser. Version 1.0 gives
a second signer no special meaning. Each signature is judged alone by sections 6
and 7.

## 6. Keys of a domain

A company shows that a key is its own by publishing the public key under its
domain. There are two places.

### 6.1 The key file

`https://<domain>/.well-known/bix-keys.json`:

```json
{
  "bix-keys": "1.0",
  "domain": "muster-gmbh.example",
  "keys": [
    { "kid": "56475aa75463474c", "alg": "Ed25519", "key": "A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg", "from": "2026-12-01" }
  ]
}
```

| Member of a key | Content |
|---|---|
| `kid`, `alg`, `key` | As in a signature. |
| `from` | The first day the key is used. A signature dated before it is invalid. |
| `until` | The last day the key is good. After it, signatures of this key are invalid. |
| `revoked` | `true` if the key was lost or stolen. All its signatures are invalid, whatever their date. |

Rules for the reader:

- HTTPS only, with a valid certificate. No fallback to HTTP.
- A redirect is followed only to the domain itself or to a subdomain of it, and only over HTTPS.
- `domain` in the file MUST equal the domain asked. Otherwise the file is not a key file of that domain.
- A reader SHOULD NOT take more than 64 KB.

A company that retires a key keeps it in the file with an `until` date, and
re-issues its BIX file under the new key before that date.

### 6.2 The DNS record

For a company that cannot put a file on its web server: one TXT record per key at
`_bix.<domain>`:

```
_bix.muster-gmbh.example. IN TXT "v=BIX1; k=ed25519; p=A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg"
```

A DNS record has no dates and no revocation. To revoke, the company removes the
record. A reader asks DNS only when the key file gave no keys. Plain DNS can be
forged on a hostile network; a reader that can check DNSSEC SHOULD do so.

### 6.3 Lookup result

For each signing domain the lookup ends in one of two ways:

- **Keys known**: a key file was read, or TXT records with `v=BIX1` were found. The list may be empty.
- **Keys not available**: no network, an error, no key file and no record.

## 7. Verification

A reader judges each signature, then the file. `today` is the day of the check.

Each signature:

| Result | When | Reason code |
|---|---|---|
| invalid | The signature does not hold (5.3). | `signature-broken` |
| unknown | It holds; the keys of its domain are not available. | `keys-not-available` |
| invalid | It holds; keys are known; this `kid` and `key` are not among them. | `key-not-published` |
| invalid | The published key has `revoked: true`. | `key-revoked` |
| invalid | The published key has `until` before `today`. | `key-expired` |
| invalid | The published key has `from` after the day of `at`. | `key-not-yet-valid` |
| confirmed | Otherwise. | `key-published` |

The file:

1. **Invalid** if any signature is invalid.
2. Else **valid, domain confirmed** if at least one signature is confirmed.
3. Else **valid, key unknown** if there is a signature.
4. Else **unsigned**.

What a reader shows and does:

- **Valid, domain confirmed**: "Signed by muster-gmbh.example." The reader names the domain, never just "verified". The person still has to know that this domain is the partner's.
- **Valid, key unknown**: the data is whole, but nothing ties the key to the domain. The reader remembers the key (section 8) and says so.
- **Unsigned**: the data is as trustworthy as the mail it came in.
- **Invalid**: the reader MUST NOT take data from the file.

`at` is written by the signer and proves no time. It is only held against `from`.

### 7.1 Warnings

Besides the result, a reader SHOULD warn:

| Code | When |
|---|---|
| `expired` | `meta.validUntil` is before `today`. |
| `declared-domain-differs` | `trust.domain` is set and no signature is from that domain. |
| `domain-differs` | The website or a mail address in the file is at a host that is neither the signing domain, nor below it, nor above it. |

## 8. Replacing a file the receiver holds

The fraud BIX is built against: a forged message says "our bank details have
changed" and names the forger's account.

A receiver that keeps a partner's data SHOULD keep the BIX file it took the data
from, or at least its content hash, its IBANs and the domain and key of each
signature that held. When a new file for the same partner arrives, it compares.

**Continuity.** The new file continues the held one if the new file is not invalid
and either

- one of its signatures holds under a domain and key that also signed the held file, or
- one of its signatures is confirmed (section 7) under a domain that signed the held file.

The second case covers a company that has changed its key.

| Code | When | Weight |
|---|---|---|
| `iban-changed-unproven` | The set of IBANs differs, and the new file does not continue the held one. One exception: the held file was unsigned and the new file is confirmed. | Stop. Confirm by phone, on a number already known, before paying. |
| `iban-changed` | The set of IBANs differs, and the new file continues the held one (or the exception applies). | Tell the person. |
| `signer-changed` | The IBANs are the same, the held file was signed, and the new file does not continue it. | Tell the person. |
| `older-revision` | The new `revision` is lower. | Do not replace. |
| `same-revision` | The `revision` is equal and the hash differs. | Note only: two files of one day; take the one that came last from the sender. |
| `not-linked` | The hash differs and `supersedes` is not the hash of the held file. | Note only: a revision may be missing in between. |
| `other-company` | Neither the VAT ID nor the name matches. | Do not replace. |

`supersedes` is a convenience for ordering. It is not a protection: anyone can copy
a hash into a forged file. The protection is continuity of the signer.

## 9. Personal data

A BIX file about a company is business data. A file about a sole trader, and any
named contact, is personal data under the GDPR.

- A writer includes only what the receiver needs to invoice, pay or reach the company.
- Contacts are optional. Role mailboxes are preferred to names.
- A file put on a public website is public. A company SHOULD publish there only what its imprint shows anyway, and send the full file to partners directly.
- A receiver uses the data for the business relationship it was sent for.

## 10. Carrying a file

**Mail.** As an attachment with the default name and the media type of section 1.

**PDF.** As an embedded file (ISO 32000-1, 7.11.4) under its default name, listed
in the `EmbeddedFiles` name tree and in the `AF` list of the catalogue, with
`AFRelationship` `Supplement` and the media type as `Subtype`. This is allowed in
PDF/A-3. In a ZUGFeRD or Factur-X invoice the BIX file sits beside `factur-x.xml`
and does not replace or change it. The BIX file is embedded before a PDF is signed
or sealed.

A BIX file inside an invoice describes the sender of the invoice. If its data and
the invoice disagree, the reader shows both and decides nothing by itself.

**Own website.** A company MAY serve its current file at
`https://<domain>/.well-known/bix.bix`.

**vCard.** A BIX file can be turned into a vCard 4.0 for address books (see
`mapping.md`). This loses the tax, payment and trust parts, which survive only as a
note. A vCard is never turned back into a BIX file.

## 11. Security notes

- **What a signature proves.** "Confirmed" proves control over the domain's web server or DNS on the day of the check. It does not prove that the domain belongs to the company named in the file. `muster-gmbh.example` and `muster-gmbh-rechnung.example` are different domains, and a reader shows the domain so that a person can see it.
- **Unknown is not confirmed.** A reader MUST NOT show the two alike.
- **Stripping.** An attacker can remove the signatures from a file. So an unsigned file that replaces a signed one is treated as a change of signer (section 8).
- **A stolen key.** The company sets `revoked` in its key file. From then on every file under that key is invalid, and it issues a new one under a new key.
- **Offline.** Without a lookup the best result is "unknown". A reader MAY cache a domain's keys for up to a day, and MUST NOT call a signature confirmed on a cache older than that.
- **Parsing.** A reader refuses files over its size limit and parses with a JSON parser that does not execute anything. Text from a file is data: it is escaped before it is shown.
- **The algorithm.** Ed25519 only. A reader MUST refuse any other `alg` in a 1.0 signature. A later version can add algorithms; an eIDAS seal (X.509) would be a new signature kind beside the domain key.

## 12. Test vectors

`test/vectors.json` holds payloads with their canonical form, content hash, default
file name, signed message and signature under public test keys. An implementation
is right when it reproduces all of them. `tool/` (TypeScript) and
`test/check_vectors.py` (Python, no packages) are two independent implementations
that do.
