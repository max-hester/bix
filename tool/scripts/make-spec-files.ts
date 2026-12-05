// Writes everything that is derived, so nothing derived is ever typed by hand:
//   spec/bix-1.0.schema.json   from BIX_SCHEMA
//   examples/**                from examples/src/*.json, signed with the public test keys
//   test/vectors.json          the test vectors a second implementation must reproduce
//
// The keys here are test keys. Their seeds are printed in test/vectors.json. Never trust a
// signature made with them.

import { mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { BIX_SCHEMA, BIX_VERSION, b64u, canonical, fileName, hex, keysFile, newKey, payloadHash, serialize, sign, signedMessage, unb64u, type BixFile, type BixPayload } from '../src/bix.ts'

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..')
const put = (path: string, body: string): void => {
  mkdirSync(dirname(join(root, path)), { recursive: true })
  writeFileSync(join(root, path), body)
}
const json = (v: unknown): string => JSON.stringify(v, null, 2) + '\n'

const seed = (start: number): Uint8Array => Uint8Array.from({ length: 32 }, (_, i) => start + i)
const TEST_KEY = newKey(seed(0))
const OTHER_KEY = newKey(seed(32))
const AT = '2026-12-05T10:00:00Z'

put('spec/bix-1.0.schema.json', json(BIX_SCHEMA))

for (const dir of ['unsigned', 'signed', 'tampered', 'revisions', 'keys']) rmSync(join(root, 'examples', dir), { recursive: true, force: true })

const sources = readdirSync(join(root, 'examples/src')).filter((f) => f.endsWith('.json')).sort()
const cases: unknown[] = []
for (const src of sources) {
  const payload = JSON.parse(readFileSync(join(root, 'examples/src', src), 'utf8')) as BixPayload
  const file: BixFile = { bix: BIX_VERSION, payload }
  const domain = payload.trust!.domain!
  const signed = sign(file, { domain, privateKey: TEST_KEY.private, at: AT })
  const name = fileName(payload)
  put(`examples/unsigned/${name}`, serialize(file))
  put(`examples/signed/${name}`, serialize(signed))
  put(`examples/keys/${domain}/bix-keys.json`, json(keysFile(domain, [{ kid: TEST_KEY.kid, alg: 'Ed25519', key: TEST_KEY.public, from: '2026-12-01' }])))
  const s = signed.signatures![0]
  cases.push({
    name: src.replace(/\.json$/, ''),
    payload,
    canonical: canonical(payload),
    hash: payloadHash(payload),
    fileName: name,
    signature: s,
    signedMessageHex: hex(signedMessage(payloadHash(payload), s)),
  })
}

// Strings that go wrong first in a second implementation: escapes, non-ASCII, a character
// outside the basic plane, and keys whose order differs between UTF-16 and code point sorting.
const hard: BixPayload = {
  meta: { issued: '2026-12-05', revision: 7 },
  entity: { name: 'Søren & Żółć "Æther" S.à r.l.', address: { line1: 'Rue de l’Église 5\tBât. B', city: 'Luxembourg', country: 'LU' } },
  ext: { 'example.test': { '😀': 'astral key', '￮': 'high basic-plane key', a: [1, 0, -5, true, false, null], 'back\\slash': 'line\nfeed "quoted" \u0001 \u007f é' } },
}
{
  const signed = sign({ bix: BIX_VERSION, payload: hard }, { domain: 'hard.example', privateKey: OTHER_KEY.private, at: AT })
  const s = signed.signatures![0]
  cases.push({ name: 'hard-strings', payload: hard, canonical: canonical(hard), hash: payloadHash(hard), fileName: fileName(hard), signature: s, signedMessageHex: hex(signedMessage(payloadHash(hard), s)) })
}

put(
  'test/vectors.json',
  json({
    about: 'BIX 1.0 test vectors. The keys are public test keys; a signature made with them proves nothing.',
    keys: [
      { seedHex: hex(unb64u(TEST_KEY.private)), public: TEST_KEY.public, kid: TEST_KEY.kid },
      { seedHex: hex(unb64u(OTHER_KEY.private)), public: OTHER_KEY.public, kid: OTHER_KEY.kid },
    ],
    cases,
  }),
)

// A changed file: the signed Muster GmbH with another (valid) IBAN, under its old name.
{
  const payload = JSON.parse(readFileSync(join(root, 'examples/src/muster-gmbh.json'), 'utf8')) as BixPayload
  const good = sign({ bix: BIX_VERSION, payload }, { domain: 'muster-gmbh.example', privateKey: TEST_KEY.private, at: AT })
  const bad = structuredClone(good)
  bad.payload.payment!.accounts![0].iban = 'DE02120300000000202051'
  put(`examples/tampered/${fileName(payload)}`, serialize(bad))

  // Revision 2 with new bank details: once from the company, once from a forger with his own key.
  const next: BixPayload = structuredClone(payload)
  next.meta = { ...next.meta, issued: '2027-03-01', revision: 2, supersedes: payloadHash(payload) }
  next.payment!.accounts = [{ iban: 'DE02120300000000202051', bic: 'BYLADEM1001', holder: 'Muster GmbH', default: true }]
  const at2 = '2027-03-01T09:00:00Z'
  put(`examples/revisions/genuine/${fileName(next)}`, serialize(sign({ bix: BIX_VERSION, payload: next }, { domain: 'muster-gmbh.example', privateKey: TEST_KEY.private, at: at2 })))
  put(`examples/revisions/forged/${fileName(next)}`, serialize(sign({ bix: BIX_VERSION, payload: next }, { domain: 'muster-gmbh.example', privateKey: OTHER_KEY.private, at: at2 })))
}

process.stdout.write(`schema, ${sources.length} examples and ${cases.length} vectors written (test key ${TEST_KEY.kid}, ${b64u(seed(0)).length} chars)\n`)
