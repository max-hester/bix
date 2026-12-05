import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { copyFileSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { Ajv2020 } from 'ajv/dist/2020.js'
import pdfLib from 'pdf-lib'
import {
  BIX_SCHEMA,
  b64u,
  canonical,
  compare,
  dnsRecord,
  fileName,
  heldOf,
  hex,
  ibanValid,
  keysFile,
  nameSlug,
  newKey,
  parse,
  payloadHash,
  readDnsRecords,
  readKeysFile,
  serialize,
  sign,
  signatureHolds,
  signedMessage,
  unb64u,
  validate,
  vcard,
  verify,
  type BixFile,
  type PublishedKey,
} from '../tool/src/bix.ts'
import { attachBix, embeddedFiles, extractBix } from '../tool/src/pdf.ts'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const read = (p: string): string => readFileSync(join(root, p), 'utf8')
const load = (p: string): BixFile => parse(read(p)).file
const vectors = JSON.parse(read('test/vectors.json')) as {
  keys: { seedHex: string; public: string; kid: string }[]
  cases: { name: string; payload: BixFile['payload']; canonical: string; hash: string; fileName: string; signature: NonNullable<BixFile['signatures']>[number]; signedMessageHex: string }[]
}
const unhex = (s: string): Uint8Array => Uint8Array.from(s.match(/../g)!.map((b) => parseInt(b, 16)))
const KEY = newKey(unhex(vectors.keys[0].seedHex))
const OTHER = newKey(unhex(vectors.keys[1].seedHex))
const GMBH = 'Muster-GmbH-211df962.bix'
const published = (more: Partial<PublishedKey> = {}): Record<string, PublishedKey[]> => ({ 'muster-gmbh.example': [{ kid: KEY.kid, alg: 'Ed25519', key: KEY.public, from: '2026-12-01', ...more }] })
const TODAY = '2026-12-06'

test('the test vectors are reproduced', () => {
  assert.equal(KEY.public, vectors.keys[0].public)
  assert.equal(KEY.kid, vectors.keys[0].kid)
  for (const c of vectors.cases) {
    assert.equal(canonical(c.payload), c.canonical, c.name)
    assert.equal(payloadHash(c.payload), c.hash, c.name)
    assert.equal(fileName(c.payload), c.fileName, c.name)
    assert.equal(hex(signedMessage(c.hash, c.signature)), c.signedMessageHex, c.name)
    const seed = vectors.keys.find((k) => k.kid === c.signature.kid)!.seedHex
    const again = sign({ bix: '1.0', payload: c.payload }, { domain: c.signature.domain, privateKey: b64u(unhex(seed)), at: c.signature.at })
    assert.deepEqual(again.signatures, [c.signature], c.name)
  }
})

test('base64url agrees with Node', () => {
  for (let n = 0; n < 70; n++) {
    const bytes = Uint8Array.from({ length: n }, (_, i) => (i * 37 + n) & 255)
    assert.equal(b64u(bytes), Buffer.from(bytes).toString('base64url'))
    assert.deepEqual(unb64u(b64u(bytes)), bytes)
  }
  assert.throws(() => unb64u('a+b/'))
  assert.throws(() => unb64u('abcde'))
})

test('canonical form: sorted keys, no floats', () => {
  assert.equal(canonical({ b: 1, a: [true, null, 'x'], c: undefined }), '{"a":[true,null,"x"],"b":1}')
  assert.throws(() => canonical({ a: 1.5 }))
  assert.throws(() => canonical({ a: 2 ** 53 }))
})

test('file names', () => {
  assert.equal(nameSlug('Müller & Söhne GmbH'), 'Mueller-Soehne-GmbH')
  assert.equal(nameSlug('  Żółć S.à r.l. / Æther  '), 'Zolc-S-a-r-l-Aether')
  assert.equal(nameSlug('株式会社'), 'bix')
  assert.equal(nameSlug('x'.repeat(100)).length, 60)
  assert.match(fileName(load(`examples/unsigned/${GMBH}`).payload), /^Muster-GmbH-[0-9a-f]{8}\.bix$/)
})

test('IBAN check digits', () => {
  assert.ok(ibanValid('DE89370400440532013000'))
  assert.ok(ibanValid('GB82WEST12345698765432'))
  assert.ok(!ibanValid('DE89370400440532013001'))
  assert.ok(!ibanValid('DE89 3704 0044 0532 0130 00'))
})

test('every example is well formed, for this reader and for Ajv', () => {
  const ajv = new Ajv2020({ allErrors: true, strict: true })
  const schemaOnDisk = JSON.parse(read('spec/bix-1.0.schema.json'))
  assert.deepEqual(schemaOnDisk, JSON.parse(JSON.stringify(BIX_SCHEMA)), 'run npm run build:spec')
  const check = ajv.compile(schemaOnDisk)
  let n = 0
  for (const dir of ['unsigned', 'signed', 'tampered', 'revisions/genuine', 'revisions/forged'])
    for (const f of readdirSync(join(root, 'examples', dir))) {
      const { file, problems } = parse(read(`examples/${dir}/${f}`))
      assert.deepEqual(problems, [], f)
      assert.ok(check(file), `${f}: ${JSON.stringify(check.errors)}`)
      if (dir !== 'tampered') assert.equal(f, fileName(file.payload))
      n++
    }
  assert.equal(n, 9)
})

test('malformed files are refused where they are wrong, and Ajv agrees on the schema part', () => {
  const ajv = new Ajv2020({ allErrors: true, strict: true })
  const check = ajv.compile(JSON.parse(read('spec/bix-1.0.schema.json')))
  const base = (): any => JSON.parse(read(`examples/signed/${GMBH}`))
  const cases: [string, (f: any) => void, string, boolean][] = [
    ['no name', (f) => delete f.payload.entity.name, '$.payload.entity.name', true],
    ['no meta', (f) => delete f.payload.meta, '$.payload.meta', true],
    ['wrong version', (f) => (f.bix = '2.0'), '$.bix', true],
    ['typo member', (f) => (f.payload.entity.vatID = 'DE1'), '$.payload.entity.vatID', true],
    ['iban with spaces', (f) => (f.payload.payment.accounts[0].iban = 'DE89 3704 0044 0532 0130 00'), '$.payload.payment.accounts[0].iban', true],
    ['lower-case country', (f) => (f.payload.entity.address.country = 'de'), '$.payload.entity.address.country', true],
    ['revision zero', (f) => (f.payload.meta.revision = 0), '$.payload.meta.revision', true],
    ['unknown role', (f) => (f.payload.contacts[0].role = 'boss'), '$.payload.contacts[0].role', true],
    ['bare ext name', (f) => (f.payload.ext = { note: 'x' }), '$.payload.ext.note', true],
    ['short signature', (f) => (f.signatures[0].sig = 'abc'), '$.signatures[0].sig', true],
    ['upper-case domain', (f) => (f.signatures[0].domain = 'Muster-GmbH.example'), '$.signatures[0].domain', true],
    ['iban check digits', (f) => (f.payload.payment.accounts[0].iban = 'DE89370400440532013001'), '$.payload.payment.accounts[0].iban', false],
    ['30 February', (f) => (f.payload.meta.issued = '2026-02-30'), '$.payload.meta.issued', false],
    ['two defaults', (f) => (f.payload.payment.accounts[1].default = true), '$.payload.payment.accounts', false],
    ['fraction in ext', (f) => (f.payload.ext = { 'example.x': 1.5 }), '$.payload', false],
    ['not NFC', (f) => (f.payload.entity.name = 'Müller'), '$.payload.entity.name', false],
  ]
  for (const [label, change, path, schemaLevel] of cases) {
    const f = base()
    change(f)
    const problems = validate(f)
    assert.ok(problems.some((p) => p.path === path), `${label}: ${JSON.stringify(problems)}`)
    assert.equal(!check(f), schemaLevel, `${label}: Ajv`)
  }
  assert.throws(() => parse('{not json'))
})

test('a later minor version is read, its new members ignored', () => {
  const f: any = JSON.parse(read(`examples/unsigned/${GMBH}`))
  f.bix = '1.3'
  f.payload.entity.futureMember = 'x'
  assert.deepEqual(validate(f), [])
  f.payload.entity.name = ''
  assert.equal(validate(f).length, 1)
})

test('signing leaves hash and file name alone', () => {
  const plain = load(`examples/unsigned/${GMBH}`)
  const signed = sign(plain, { domain: 'muster-gmbh.example', privateKey: KEY.private, at: '2026-12-05T10:00:00Z' })
  assert.equal(fileName(signed.payload), fileName(plain.payload))
  assert.equal(serialize(signed), read(`examples/signed/${GMBH}`))
  const twice = sign(signed, { domain: 'steuerberater.example', privateKey: OTHER.private, at: '2026-12-05T11:00:00Z' })
  assert.equal(twice.signatures!.length, 2)
  assert.ok(twice.signatures!.every((s) => signatureHolds(twice, s)))
  assert.equal(sign(twice, { domain: 'muster-gmbh.example', privateKey: KEY.private, at: '2026-12-06T10:00:00Z' }).signatures!.length, 2)
})

test('the four results', () => {
  const signed = load(`examples/signed/${GMBH}`)
  assert.equal(verify(signed, published(), TODAY).result, 'confirmed')
  assert.equal(verify(signed, {}, TODAY).result, 'unknown')
  assert.equal(verify(signed, { 'muster-gmbh.example': null }, TODAY).result, 'unknown')
  assert.equal(verify(load(`examples/unsigned/${GMBH}`), {}, TODAY).result, 'unsigned')
  const tampered = verify(load(`examples/tampered/${GMBH}`), published(), TODAY)
  assert.equal(tampered.result, 'invalid')
  assert.equal(tampered.signatures[0].reason, 'signature-broken')
})

test('invalid: key revoked, expired, too young, or not the one the domain publishes', () => {
  const signed = load(`examples/signed/${GMBH}`)
  const reason = (p: Record<string, PublishedKey[]>): string => verify(signed, p, TODAY).signatures[0].reason
  assert.equal(reason(published({ revoked: true })), 'key-revoked')
  assert.equal(reason(published({ until: '2026-12-05' })), 'key-expired')
  assert.equal(reason(published({ until: TODAY })), 'key-published')
  assert.equal(reason(published({ from: '2026-12-06' })), 'key-not-yet-valid')
  assert.equal(reason({ 'muster-gmbh.example': [] }), 'key-not-published')
  assert.equal(reason({ 'muster-gmbh.example': [{ kid: OTHER.kid, alg: 'Ed25519', key: OTHER.public }] }), 'key-not-published')
  // A signature moved under another domain name is broken: the domain is signed too.
  const moved = structuredClone(signed)
  moved.signatures![0].domain = 'boese.example'
  assert.equal(verify(moved, {}, TODAY).result, 'invalid')
  // One bad signature spoils the file, even beside a good one.
  const mixed = structuredClone(signed)
  mixed.signatures!.push({ ...mixed.signatures![0], domain: 'boese.example' })
  assert.equal(verify(mixed, published(), TODAY).result, 'invalid')
})

test('warnings: expired file, foreign addresses, declared domain', () => {
  const signed = load(`examples/signed/${GMBH}`)
  assert.deepEqual(verify(signed, published(), TODAY).warnings, [])
  assert.deepEqual(verify(signed, published(), '2028-01-01').warnings.map((w) => w.code), ['expired'])
  const odd = structuredClone(load(`examples/unsigned/${GMBH}`))
  odd.payload.channels!.email = 'muster-gmbh@gmail.example'
  const v = verify(sign(odd, { domain: 'andere.example', privateKey: KEY.private, at: '2026-12-05T10:00:00Z' }), {}, TODAY)
  assert.deepEqual(v.warnings.map((w) => w.code), ['declared-domain-differs', 'domain-differs'])
})

test('a change of bank details: genuine and forged', () => {
  const held = load(`examples/signed/${GMBH}`)
  const genuine = load('examples/revisions/genuine/Muster-GmbH-de7acf8e.bix')
  const forged = load('examples/revisions/forged/Muster-GmbH-de7acf8e.bix')
  const codes = (incoming: BixFile, p: Record<string, PublishedKey[] | null>): string[] => compare(heldOf(held), incoming, verify(incoming, p, '2027-03-02')).map((w) => w.code)
  assert.deepEqual(codes(genuine, {}), ['iban-changed'])
  assert.deepEqual(codes(genuine, published()), ['iban-changed'])
  // The forger copies everything, including the supersedes link, but cannot sign with the company key.
  assert.deepEqual(codes(forged, {}), ['iban-changed-unproven'])
  assert.deepEqual(codes(forged, published()), ['iban-changed-unproven'])
  assert.equal(verify(forged, published(), '2027-03-02').result, 'invalid')
  // Stripping the signature does not help him either.
  assert.deepEqual(codes({ bix: '1.0', payload: forged.payload }, {}), ['iban-changed-unproven'])
  // The same file again: nothing to say. An old revision on top of a new one: said.
  assert.deepEqual(codes(held, {}), [])
  assert.deepEqual(compare(heldOf(genuine), held, verify(held, {}, TODAY)).map((w) => w.code), ['iban-changed', 'older-revision'])
  // Key rotation: new key, but the domain confirms it.
  const rotated = sign({ bix: '1.0', payload: genuine.payload }, { domain: 'muster-gmbh.example', privateKey: OTHER.private, at: '2027-03-01T09:00:00Z' })
  assert.deepEqual(codes(rotated, { 'muster-gmbh.example': [{ kid: OTHER.kid, alg: 'Ed25519', key: OTHER.public }] }), ['iban-changed'])
  // Same revision number, other content.
  const twin = structuredClone(held)
  twin.payload.channels!.phone = '+49 30 7654321'
  assert.deepEqual(codes(sign({ bix: '1.0', payload: twin.payload }, { domain: 'muster-gmbh.example', privateKey: KEY.private, at: '2026-12-05T12:00:00Z' }), {}), ['same-revision'])
  // No link to the held file.
  const unlinked = structuredClone(genuine)
  delete unlinked.payload.meta.supersedes
  const resigned = sign({ bix: '1.0', payload: unlinked.payload }, { domain: 'muster-gmbh.example', privateKey: KEY.private, at: '2027-03-01T09:00:00Z' })
  assert.deepEqual(codes(resigned, {}), ['iban-changed', 'not-linked'])
})

test('published keys: file and DNS', () => {
  const body = JSON.stringify(keysFile('Muster-GmbH.example', published()['muster-gmbh.example']))
  assert.deepEqual(readKeysFile(body, 'muster-gmbh.example'), published()['muster-gmbh.example'])
  assert.throws(() => readKeysFile(body, 'andere.example'))
  assert.throws(() => readKeysFile('{"keys":[]}', 'muster-gmbh.example'))
  assert.deepEqual(readDnsRecords(['v=spf1 -all', dnsRecord(KEY.public), 'v=BIX1; k=ed25519; p=']), [{ kid: KEY.kid, alg: 'Ed25519', key: KEY.public }])
})

test('vCard export', () => {
  const v = vcard(load(`examples/unsigned/${GMBH}`).payload)
  assert.ok(v.startsWith('BEGIN:VCARD\r\nVERSION:4.0\r\n'))
  assert.ok(v.includes('ORG:Muster GmbH\r\n'))
  assert.ok(v.includes('ADR;TYPE=work:;Hinterhaus;Musterstraße 12;Berlin;;10115;DE\r\n'))
  assert.ok(v.includes('TEL;TYPE=work,voice;VALUE=uri:tel:+493012345670\r\n'))
  assert.ok(v.replace(/\r\n /g, '').includes('IBAN: DE89370400440532013000\\, BIC: COBADEFFXXX'))
  for (const line of v.split('\r\n')) assert.ok(Buffer.byteLength(line) <= 75, line)
})

test('PDF: attach beside an e-invoice XML, extract the same bytes', async () => {
  const doc = await pdfLib.PDFDocument.create()
  doc.addPage([300, 200])
  await doc.attach(new TextEncoder().encode('<rsm:CrossIndustryInvoice/>'), 'factur-x.xml', { mimeType: 'text/xml', afRelationship: pdfLib.AFRelationship.Alternative })
  const invoice = await doc.save()
  const bix = readFileSync(join(root, 'examples/signed', GMBH))
  const out = await attachBix(invoice, bix, GMBH, new Date('2026-12-05T10:00:00Z'))
  const files = await embeddedFiles(out)
  assert.deepEqual(files.map((f) => f.name).sort(), ['Muster-GmbH-211df962.bix', 'factur-x.xml'])
  const found = await extractBix(out)
  assert.equal(found.length, 1)
  assert.deepEqual(Buffer.from(found[0].bytes), bix)
  assert.equal(new TextDecoder().decode(files.find((f) => f.name === 'factur-x.xml')!.bytes), '<rsm:CrossIndustryInvoice/>')
  assert.deepEqual(await extractBix(invoice), [])
})

test('the command-line tool, end to end, against a local key server', async () => {
  const run = promisify(execFile)
  const dir = mkdtempSync(join(tmpdir(), 'bix-test-'))
  const bin = join(root, 'tool/bin/bix.mjs')
  let keysBody = ''
  const server = createServer((req, res) => {
    if (req.url === '/.well-known/bix-keys.json' && keysBody) res.writeHead(200, { 'content-type': 'application/json' }).end(keysBody)
    else res.writeHead(404).end()
  })
  await new Promise<void>((done) => server.listen(0, '127.0.0.1', done))
  const env = { ...process.env, BIX_TEST_ORIGIN: `http://127.0.0.1:${(server.address() as { port: number }).port}` }
  const bix = async (...argv: string[]): Promise<{ code: number; out: string }> => {
    try {
      const r = await run(process.execPath, [bin, ...argv], { cwd: dir, env })
      return { code: 0, out: r.stdout }
    } catch (e) {
      const err = e as { code: number; stdout: string; stderr: string }
      return { code: err.code, out: err.stdout + err.stderr }
    }
  }
  try {
    copyFileSync(join(root, 'examples/src/muster-gmbh.json'), join(dir, 'draft.json'))
    const made = await bix('new', '--from', 'draft.json')
    assert.equal(made.code, 0, made.out)
    const name = made.out.trim()
    assert.equal(name, GMBH)
    assert.equal((await bix('verify', name)).code, 3)

    assert.equal((await bix('keygen', '--domain', 'muster-gmbh.example')).code, 0)
    assert.equal((await bix('keygen', '--domain', 'muster-gmbh.example')).code, 1, 'a key file is not overwritten')
    assert.equal((await bix('sign', name, '--key', 'muster-gmbh.example.bixkey')).out.trim(), name)
    assert.equal((await bix('name', name)).out.trim(), name)
    assert.equal((await bix('hash', name)).out.trim().slice(0, 8), '211df962')

    assert.equal((await bix('verify', name, '--offline')).code, 2)
    assert.equal((await bix('verify', name)).code, 2, 'the server has no key file yet')
    keysBody = (await bix('keys', '--key', 'muster-gmbh.example.bixkey')).out
    const ok = await bix('verify', name)
    assert.equal(ok.code, 0, ok.out)
    assert.match(ok.out, /^VALID, DOMAIN CONFIRMED/)

    // One digit of the IBAN changed to another valid IBAN.
    writeFileSync(join(dir, 'changed.bix'), readFileSync(join(dir, name), 'utf8').replace('DE89370400440532013000', 'DE02120300000000202051'))
    const bad = await bix('verify', 'changed.bix')
    assert.equal(bad.code, 1)
    assert.match(bad.out, /^INVALID/)

    // The domain revokes the key.
    const k = JSON.parse(keysBody)
    k.keys[0].revoked = true
    keysBody = JSON.stringify(k)
    assert.equal((await bix('verify', name)).code, 1)
    keysBody = JSON.stringify({ ...k, keys: [{ ...k.keys[0], revoked: false }] })

    // Into a PDF and out again.
    const doc = await pdfLib.PDFDocument.create()
    doc.addPage([300, 200])
    writeFileSync(join(dir, 'rechnung.pdf'), await doc.save())
    assert.equal((await bix('attach', name, 'rechnung.pdf')).out.trim(), 'rechnung.bix.pdf')
    assert.equal((await bix('verify', 'rechnung.bix.pdf')).code, 0)
    const outDir = mkdtempSync(join(tmpdir(), 'bix-out-'))
    assert.equal((await bix('extract', 'rechnung.bix.pdf', '--out', outDir)).code, 0)
    assert.deepEqual(readFileSync(join(outDir, name)), readFileSync(join(dir, name)))

    // A forged change of bank details against the held file.
    copyFileSync(join(root, 'examples/revisions/forged/Muster-GmbH-de7acf8e.bix'), join(dir, 'forged.bix'))
    const forged = await bix('verify', 'forged.bix', '--held', name, '--offline')
    assert.match(forged.out, /Confirm the change by phone/)

    assert.match((await bix('vcard', name)).out, /^BEGIN:VCARD/)
    assert.match((await bix('keys', '--key', 'muster-gmbh.example.bixkey', '--dns')).out, /^_bix\.muster-gmbh\.example\. IN TXT "v=BIX1; k=ed25519; p=/)
  } finally {
    server.close()
  }
})
