// BIX 1.0 -- Business Identity Exchange. The pure core of the reference implementation:
// canonical form, hash, file name, schema check, signing, verification, version comparison and
// the vCard export. No file access, no network and no platform crypto here, so the same file
// runs in Node, in a browser and on a phone. Files, DNS and HTTPS live in cli.ts.
//
// The normative text is spec/BIX-1.0.md. Where this file and the spec disagree, the spec wins
// and this file has a bug.

import { ed25519 } from '@noble/curves/ed25519.js'
import { sha256 } from '@noble/hashes/sha2.js'

export const BIX_VERSION = '1.0'
export const BIX_EXTENSION = '.bix'
/** Provisional: a vendor-tree name until a media type is registered. */
export const BIX_MEDIA_TYPE = 'application/vnd.taktwert.bix+json'
/** Starts every signed message, so a BIX signature can never be mistaken for another one. */
const SIGN_PREFIX = 'BIX1\n'

// ---------------------------------------------------------------------------------------------
// Types

export interface BixAddress {
  line1: string
  line2?: string
  line3?: string
  postCode?: string
  city: string
  subdivision?: string
  country: string
}

export interface BixEntity {
  name: string
  tradingName?: string
  legalForm?: string
  address: BixAddress
  vatId?: string
  taxNumber?: string
  businessId?: string
  register?: { court?: string; number: string }
  smallBusiness?: boolean
  legalNotice?: string
  representatives?: string[]
  ids?: { scheme: string; id: string }[]
}

export interface BixAccount {
  iban: string
  bic?: string
  holder?: string
  bank?: string
  currency?: string
  purpose?: string
  default?: boolean
}

export type BixRole = 'invoicing' | 'payables' | 'receivables' | 'purchasing' | 'sales' | 'management' | 'privacy' | 'support' | 'general' | 'other'

export interface BixContact {
  role: BixRole
  name?: string
  email?: string
  phone?: string
  languages?: string[]
}

export interface BixPayload {
  meta: { issued: string; revision: number; validUntil?: string; supersedes?: string; language?: string }
  entity: BixEntity
  einvoice?: {
    receive?: { formats?: string[]; email?: string; peppolId?: string; leitwegId?: string; buyerReference?: string; note?: string }
    send?: { formats?: string[] }
  }
  payment?: { accounts?: BixAccount[]; creditorId?: string; termsDays?: number }
  contacts?: BixContact[]
  channels?: { website?: string; email?: string; phone?: string; fax?: string }
  trust?: { domain?: string; evidence?: { type: string; url?: string; id?: string }[] }
  ext?: Record<string, unknown>
}

export interface BixSignature {
  alg: 'Ed25519'
  /** The domain that vouches for the file. Lower case; an international name in its xn-- form. */
  domain: string
  /** First 16 hex digits of SHA-256 over the raw public key. */
  kid: string
  /** The raw 32-byte public key, base64url without padding. */
  key: string
  /** When the signature was made, UTC, to the second: 2026-12-05T10:00:00Z. */
  at: string
  /** The 64-byte signature, base64url without padding. */
  sig: string
}

export interface BixFile {
  bix: string
  payload: BixPayload
  signatures?: BixSignature[]
}

/** One key as a domain publishes it. */
export interface PublishedKey {
  kid: string
  alg: 'Ed25519'
  key: string
  from?: string
  until?: string
  revoked?: boolean
}

export interface Problem {
  path: string
  message: string
  /** True for a member this version does not know. A reader of a later 1.x file ignores these. */
  unknown?: boolean
}

// ---------------------------------------------------------------------------------------------
// Bytes and text

const utf8 = new TextEncoder()

export function hex(b: Uint8Array): string {
  let s = ''
  for (const x of b) s += x.toString(16).padStart(2, '0')
  return s
}

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'

/** base64url without padding (RFC 4648 section 5). */
export function b64u(b: Uint8Array): string {
  let s = ''
  for (let i = 0; i < b.length; i += 3) {
    const n = (b[i] << 16) | ((b[i + 1] ?? 0) << 8) | (b[i + 2] ?? 0)
    s += B64[n >> 18] + B64[(n >> 12) & 63]
    if (i + 1 < b.length) s += B64[(n >> 6) & 63]
    if (i + 2 < b.length) s += B64[n & 63]
  }
  return s
}

/** The bytes of a base64url text. Throws on any other character and on an impossible length. */
export function unb64u(s: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) throw new Error('not base64url')
  const out = new Uint8Array(Math.floor((s.length * 3) / 4))
  let o = 0
  for (let i = 0; i < s.length; i += 4) {
    const c = [0, 1, 2, 3].map((k) => (i + k < s.length ? B64.indexOf(s[i + k]) : 0))
    const n = (c[0] << 18) | (c[1] << 12) | (c[2] << 6) | c[3]
    out[o++] = n >> 16
    if (i + 2 < s.length) out[o++] = (n >> 8) & 255
    if (i + 3 < s.length) out[o++] = n & 255
  }
  return out
}

/**
 * The canonical text of a value (RFC 8785, JCS, limited to what every language writes the
 * same): objects with keys sorted by UTF-16 code units, arrays, strings, safe integers, true,
 * false and null; no white space. A fraction, NaN or a number beyond 2^53 throws, so a hash
 * never depends on how one language prints a float. A key whose value is undefined is left out.
 */
export function canonical(v: unknown): string {
  if (v === null || v === undefined) return 'null'
  if (typeof v === 'boolean') return v ? 'true' : 'false'
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v)) throw new Error(`${v} is not a whole number that every language keeps exact`)
    return String(v)
  }
  if (typeof v === 'string') return JSON.stringify(v)
  if (Array.isArray(v)) return `[${v.map((x) => canonical(x)).join(',')}]`
  if (typeof v !== 'object') throw new Error(`a ${typeof v} has no canonical form`)
  const o = v as Record<string, unknown>
  const keys = Object.keys(o).filter((k) => o[k] !== undefined).sort()
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonical(o[k])}`).join(',')}}`
}

/** The content hash: SHA-256 over the canonical payload, 64 lower-case hex digits. */
export function payloadHash(payload: BixPayload): string {
  return hex(sha256(utf8.encode(canonical(payload))))
}

const TRANSLIT: Record<string, string> = { ä: 'ae', ö: 'oe', ü: 'ue', Ä: 'Ae', Ö: 'Oe', Ü: 'Ue', ß: 'ss', æ: 'ae', Æ: 'Ae', ø: 'o', Ø: 'O', œ: 'oe', Œ: 'Oe', ł: 'l', Ł: 'L', đ: 'd', Đ: 'D' }

/** A company name as a file name part: ASCII letters and digits, single hyphens, at most 60 long. */
export function nameSlug(name: string): string {
  const ascii = [...name.normalize('NFC')]
    .map((ch) => TRANSLIT[ch] ?? ch)
    .join('')
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
  const slug = ascii.replace(/[^A-Za-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 60).replace(/-+$/, '')
  return slug || 'bix'
}

/** The default file name: company name, a hyphen, the first eight digits of the content hash. */
export function fileName(payload: BixPayload): string {
  return `${nameSlug(payload.entity.name)}-${payloadHash(payload).slice(0, 8)}${BIX_EXTENSION}`
}

// ---------------------------------------------------------------------------------------------
// Schema. This object is the source of spec/bix-1.0.schema.json (tool/scripts/make-spec-files.ts).

type Schema = { [k: string]: unknown }
const str = (maxLength: number, more: Schema = {}): Schema => ({ type: 'string', minLength: 1, maxLength, ...more })
const obj = (required: string[], properties: Record<string, Schema>, more: Schema = {}): Schema => ({ type: 'object', required, properties, additionalProperties: false, ...more })
const list = (items: Schema, maxItems: number): Schema => ({ type: 'array', items, minItems: 1, maxItems })
const ref = (name: string): Schema => ({ $ref: `#/$defs/${name}` })

export const BIX_SCHEMA: Schema = {
  $schema: 'https://json-schema.org/draft/2020-12/schema',
  $id: 'urn:bix:1.0:schema',
  title: 'BIX 1.0 -- Business Identity Exchange',
  ...obj(
    ['bix', 'payload'],
    {
      bix: { type: 'string', const: BIX_VERSION },
      payload: ref('payload'),
      signatures: { type: 'array', items: ref('signature'), maxItems: 16 },
    },
  ),
  $defs: {
    date: { type: 'string', pattern: '^[0-9]{4}-[0-9]{2}-[0-9]{2}$' },
    timestamp: { type: 'string', pattern: '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$' },
    hash: { type: 'string', pattern: '^[0-9a-f]{64}$' },
    country: { type: 'string', pattern: '^[A-Z]{2}$' },
    currency: { type: 'string', pattern: '^[A-Z]{3}$' },
    language: { type: 'string', pattern: '^[a-z]{2,3}(-[A-Z]{2})?$' },
    domain: { type: 'string', maxLength: 253, pattern: '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$' },
    email: { type: 'string', maxLength: 254, pattern: '^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$' },
    phone: { type: 'string', maxLength: 32, pattern: '^\\+[0-9][0-9 ()/-]{4,30}$' },
    url: { type: 'string', maxLength: 2000, pattern: '^https?://[^\\s]+$' },
    formats: list({ type: 'string', maxLength: 40, pattern: '^[a-z0-9]+([.-][a-z0-9]+)*$' }, 20),
    address: obj(['line1', 'city', 'country'], {
      line1: str(200),
      line2: str(200),
      line3: str(200),
      postCode: str(20),
      city: str(100),
      subdivision: str(100),
      country: ref('country'),
    }),
    entity: obj(['name', 'address'], {
      name: str(200),
      tradingName: str(200),
      legalForm: str(60),
      address: ref('address'),
      vatId: { type: 'string', pattern: '^[A-Z]{2}[A-Z0-9+*]{2,12}$' },
      taxNumber: str(40),
      businessId: str(40),
      register: obj(['number'], { court: str(100), number: str(40) }),
      smallBusiness: { type: 'boolean' },
      legalNotice: str(1000),
      representatives: list(str(200), 20),
      ids: list(obj(['scheme', 'id'], { scheme: { type: 'string', pattern: '^[A-Za-z0-9][A-Za-z0-9.-]{0,19}$' }, id: str(100) }), 20),
    }),
    account: obj(['iban'], {
      iban: { type: 'string', pattern: '^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$' },
      bic: { type: 'string', pattern: '^[A-Z]{6}[A-Z0-9]{2}([A-Z0-9]{3})?$' },
      holder: str(200),
      bank: str(200),
      currency: ref('currency'),
      purpose: str(100),
      default: { type: 'boolean' },
    }),
    contact: obj(['role'], {
      role: { type: 'string', enum: ['invoicing', 'payables', 'receivables', 'purchasing', 'sales', 'management', 'privacy', 'support', 'general', 'other'] },
      name: str(200),
      email: ref('email'),
      phone: ref('phone'),
      languages: list(ref('language'), 10),
    }),
    payload: obj(['meta', 'entity'], {
      meta: obj(['issued', 'revision'], {
        issued: ref('date'),
        revision: { type: 'integer', minimum: 1, maximum: 99999999 },
        validUntil: ref('date'),
        supersedes: ref('hash'),
        language: ref('language'),
      }),
      entity: ref('entity'),
      einvoice: obj([], {
        receive: obj([], {
          formats: ref('formats'),
          email: ref('email'),
          peppolId: { type: 'string', maxLength: 60, pattern: '^[0-9]{4}:[^\\s]+$' },
          leitwegId: { type: 'string', maxLength: 46, pattern: '^[0-9]{2,12}(-[A-Za-z0-9]{1,30})?-[0-9]{2}$' },
          buyerReference: str(100),
          note: str(500),
        }),
        send: obj([], { formats: ref('formats') }),
      }),
      payment: obj([], {
        accounts: list(ref('account'), 20),
        creditorId: { type: 'string', pattern: '^[A-Z]{2}[0-9]{2}[A-Z0-9]{3}[A-Z0-9]{1,28}$' },
        termsDays: { type: 'integer', minimum: 0, maximum: 365 },
      }),
      contacts: list(ref('contact'), 50),
      channels: obj([], { website: ref('url'), email: ref('email'), phone: ref('phone'), fax: ref('phone') }),
      trust: obj([], {
        domain: ref('domain'),
        evidence: list(obj(['type'], { type: { type: 'string', pattern: '^[a-z0-9]+([.-][a-z0-9]+)*$', maxLength: 40 }, url: ref('url'), id: str(100) }), 20),
      }),
      ext: { type: 'object', propertyNames: { pattern: '^[a-z0-9-]+(\\.[a-z0-9-]+)+$' } },
    }),
    signature: obj(['alg', 'domain', 'kid', 'key', 'at', 'sig'], {
      alg: { type: 'string', const: 'Ed25519' },
      domain: ref('domain'),
      kid: { type: 'string', pattern: '^[0-9a-f]{16}$' },
      key: { type: 'string', pattern: '^[A-Za-z0-9_-]{43}$' },
      at: ref('timestamp'),
      sig: { type: 'string', pattern: '^[A-Za-z0-9_-]{86}$' },
    }),
  },
}

/** A checker for the part of JSON Schema that BIX_SCHEMA uses. The tests hold it against Ajv. */
function checkSchema(v: unknown, s: Schema, path: string, out: Problem[]): void {
  if (typeof s.$ref === 'string') {
    const name = s.$ref.slice('#/$defs/'.length)
    return checkSchema(v, (BIX_SCHEMA.$defs as Record<string, Schema>)[name], path, out)
  }
  const fail = (message: string, unknown?: boolean): void => void out.push(unknown ? { path, message, unknown } : { path, message })
  const type = s.type as string | undefined
  if (type === 'string') {
    if (typeof v !== 'string') return fail('must be a text')
    const len = [...v].length
    if (typeof s.minLength === 'number' && len < s.minLength) fail('must not be empty')
    if (typeof s.maxLength === 'number' && len > s.maxLength) fail(`must be at most ${s.maxLength} characters`)
    if (typeof s.pattern === 'string' && !new RegExp(s.pattern, 'u').test(v)) fail('has the wrong form')
    if (Array.isArray(s.enum) && !s.enum.includes(v)) fail(`must be one of: ${s.enum.join(', ')}`)
    if (s.const !== undefined && v !== s.const) fail(`must be "${String(s.const)}"`)
    return
  }
  if (type === 'integer') {
    if (typeof v !== 'number' || !Number.isSafeInteger(v)) return fail('must be a whole number')
    if (typeof s.minimum === 'number' && v < s.minimum) fail(`must be at least ${s.minimum}`)
    if (typeof s.maximum === 'number' && v > s.maximum) fail(`must be at most ${s.maximum}`)
    return
  }
  if (type === 'boolean') {
    if (typeof v !== 'boolean') fail('must be true or false')
    return
  }
  if (type === 'array') {
    if (!Array.isArray(v)) return fail('must be a list')
    if (typeof s.minItems === 'number' && v.length < s.minItems) fail('must not be an empty list')
    if (typeof s.maxItems === 'number' && v.length > s.maxItems) fail(`must have at most ${s.maxItems} entries`)
    if (s.items) v.forEach((x, i) => checkSchema(x, s.items as Schema, `${path}[${i}]`, out))
    return
  }
  if (type === 'object') {
    if (v === null || typeof v !== 'object' || Array.isArray(v)) return fail('must be an object')
    const o = v as Record<string, unknown>
    const props = (s.properties ?? {}) as Record<string, Schema>
    for (const k of (s.required ?? []) as string[]) if (!(k in o)) out.push({ path: `${path}.${k}`, message: 'is missing' })
    const names = s.propertyNames as Schema | undefined
    for (const k of Object.keys(o)) {
      const at = `${path}.${k}`
      if (props[k]) checkSchema(o[k], props[k], at, out)
      else if (s.additionalProperties === false) out.push({ path: at, message: 'is not a BIX 1.0 member', unknown: true })
      if (names && typeof names.pattern === 'string' && !new RegExp(names.pattern, 'u').test(k)) out.push({ path: at, message: 'must be named with a reverse domain prefix, such as de.example.field' })
    }
  }
}

/** True for a real calendar day written YYYY-MM-DD. */
function realDate(d: string): boolean {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(d)
  if (!m) return false
  const t = new Date(Date.UTC(+m[1], +m[2] - 1, +m[3]))
  return t.getUTCFullYear() === +m[1] && t.getUTCMonth() === +m[2] - 1 && t.getUTCDate() === +m[3]
}

/** The ISO 13616 check: letters become 10 to 35, the first four characters move to the end, mod 97 is 1. */
export function ibanValid(iban: string): boolean {
  if (!/^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$/.test(iban)) return false
  let rest = 0
  for (const ch of iban.slice(4) + iban.slice(0, 4)) {
    const n = ch >= 'A' ? ch.charCodeAt(0) - 55 : +ch
    rest = (n > 9 ? rest * 100 + n : rest * 10 + n) % 97
  }
  return rest === 1
}

function eachString(v: unknown, path: string, visit: (s: string, path: string) => void): void {
  if (typeof v === 'string') visit(v, path)
  else if (Array.isArray(v)) v.forEach((x, i) => eachString(x, `${path}[${i}]`, visit))
  else if (v && typeof v === 'object')
    for (const [k, x] of Object.entries(v)) {
      visit(k, `${path}.${k}`)
      eachString(x, `${path}.${k}`, visit)
    }
}

/**
 * Everything wrong with a file as data: the schema, then the rules a schema cannot say (real
 * dates, the IBAN check digits, one default account, Unicode NFC, no fractions). An empty list
 * means the file is well formed. It says nothing about signatures; that is verify().
 *
 * A file of a later minor version (1.1, 1.2) is read by the 1.0 rules, and members this version
 * does not know are not reported.
 */
export function validate(file: unknown): Problem[] {
  const out: Problem[] = []
  const f = file as Partial<BixFile> | null
  if (f === null || typeof f !== 'object' || Array.isArray(f)) return [{ path: '$', message: 'must be a JSON object' }]
  const later = typeof f.bix === 'string' && /^1\.[1-9][0-9]*$/.test(f.bix)
  if (typeof f.bix === 'string' && !later && f.bix !== BIX_VERSION) return [{ path: '$.bix', message: `is version ${f.bix}; this reader knows 1.x` }]
  checkSchema(later ? { ...f, bix: BIX_VERSION } : f, BIX_SCHEMA, '$', out)
  const problems = later ? out.filter((p) => !p.unknown) : out
  const p = f.payload
  if (!p || typeof p !== 'object') return problems
  try {
    canonical(p)
  } catch (e) {
    problems.push({ path: '$.payload', message: `has no canonical form: ${(e as Error).message}` })
  }
  eachString(p, '$.payload', (s, path) => {
    if (s !== s.normalize('NFC')) problems.push({ path, message: 'must be in Unicode form NFC' })
    // eslint-disable-next-line no-control-regex
    if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(s) || /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/.test(s)) problems.push({ path, message: 'holds a control character or a broken character' })
  })
  for (const key of ['issued', 'validUntil'] as const) {
    const d = p.meta?.[key]
    if (typeof d === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(d) && !realDate(d)) problems.push({ path: `$.payload.meta.${key}`, message: 'is not a day in the calendar' })
  }
  if (p.meta?.validUntil && p.meta.issued && p.meta.validUntil < p.meta.issued) problems.push({ path: '$.payload.meta.validUntil', message: 'is before the issue date' })
  const accounts = Array.isArray(p.payment?.accounts) ? p.payment.accounts : []
  accounts.forEach((a, i) => {
    if (typeof a?.iban === 'string' && /^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$/.test(a.iban) && !ibanValid(a.iban)) problems.push({ path: `$.payload.payment.accounts[${i}].iban`, message: 'fails the IBAN check digits' })
  })
  if (accounts.filter((a) => a?.default === true).length > 1) problems.push({ path: '$.payload.payment.accounts', message: 'has more than one default account' })
  const ibans = accounts.map((a) => a?.iban)
  if (new Set(ibans).size !== ibans.length) problems.push({ path: '$.payload.payment.accounts', message: 'lists the same IBAN twice' })
  return problems
}

/**
 * Read the text of a .bix file. Throws on text that is not JSON; otherwise returns the file and
 * its problems. A byte order mark at the start is accepted and dropped.
 */
export function parse(text: string): { file: BixFile; problems: Problem[] } {
  const file = JSON.parse(text.replace(/^\ufeff/, '')) as BixFile
  return { file, problems: validate(file) }
}

/** The text of a file as written to disk: two-space indent, members in a fixed order, one line feed at the end. */
export function serialize(file: BixFile): string {
  const ordered: BixFile = { bix: file.bix, payload: file.payload }
  if (file.signatures?.length) ordered.signatures = file.signatures
  return JSON.stringify(ordered, null, 2) + '\n'
}

// ---------------------------------------------------------------------------------------------
// Keys and signatures

/** The key ID: the first 16 hex digits of SHA-256 over the raw 32-byte public key. */
export function keyId(publicKey: Uint8Array): string {
  return hex(sha256(publicKey)).slice(0, 16)
}

export interface BixKeyPair {
  /** The 32-byte seed, base64url. Keep it secret. */
  private: string
  public: string
  kid: string
}

/** A new key pair, or the pair that belongs to a given 32-byte seed. */
export function newKey(seed?: Uint8Array): BixKeyPair {
  const priv = seed ?? ed25519.utils.randomPrivateKey()
  if (priv.length !== 32) throw new Error('an Ed25519 seed is 32 bytes')
  const pub = ed25519.getPublicKey(priv)
  return { private: b64u(priv), public: b64u(pub), kid: keyId(pub) }
}

/** The bytes a signature covers: the prefix, then the canonical form of the hash and the signature's own fields. */
export function signedMessage(hash: string, s: Pick<BixSignature, 'alg' | 'domain' | 'kid' | 'key' | 'at'>): Uint8Array {
  return utf8.encode(SIGN_PREFIX + canonical({ alg: s.alg, at: s.at, domain: s.domain, hash, key: s.key, kid: s.kid }))
}

/** `at` as the format wants it, from a Date. */
export function timestamp(d: Date): string {
  return d.toISOString().slice(0, 19) + 'Z'
}

/**
 * The file with one more signature. A signature of the same domain and key that is already there
 * is replaced. The payload is not touched, so the hash and the file name stay the same.
 */
export function sign(file: BixFile, by: { domain: string; privateKey: string; at: string }): BixFile {
  const priv = unb64u(by.privateKey)
  const pub = ed25519.getPublicKey(priv)
  const head = { alg: 'Ed25519' as const, domain: by.domain.toLowerCase(), kid: keyId(pub), key: b64u(pub), at: by.at }
  const sig = b64u(ed25519.sign(signedMessage(payloadHash(file.payload), head), priv))
  const others = (file.signatures ?? []).filter((s) => !(s.domain === head.domain && s.kid === head.kid))
  return { bix: file.bix, payload: file.payload, signatures: [...others, { ...head, sig }] }
}

/** True if the signature was made over this payload by the key it names. Says nothing about who owns the key. */
export function signatureHolds(file: BixFile, s: BixSignature): boolean {
  try {
    if (s.alg !== 'Ed25519') return false
    const pub = unb64u(s.key)
    if (pub.length !== 32 || keyId(pub) !== s.kid) return false
    return ed25519.verify(unb64u(s.sig), signedMessage(payloadHash(file.payload), s), pub)
  } catch {
    return false
  }
}

// ---------------------------------------------------------------------------------------------
// Published keys

/** The object a domain serves at https://<domain>/.well-known/bix-keys.json. */
export function keysFile(domain: string, keys: PublishedKey[]): { 'bix-keys': string; domain: string; keys: PublishedKey[] } {
  return { 'bix-keys': '1.0', domain: domain.toLowerCase(), keys }
}

/** The keys in a fetched bix-keys.json. Throws if it is not one, or if it is for another domain. */
export function readKeysFile(text: string, domain: string): PublishedKey[] {
  const o = JSON.parse(text.replace(/^\ufeff/, '')) as { 'bix-keys'?: unknown; domain?: unknown; keys?: unknown }
  if (!o || typeof o !== 'object' || typeof o['bix-keys'] !== 'string' || !/^1\.\d+$/.test(o['bix-keys'])) throw new Error('not a bix-keys file')
  if (o.domain !== domain.toLowerCase()) throw new Error(`the key file is for ${String(o.domain)}, not for ${domain}`)
  if (!Array.isArray(o.keys)) throw new Error('the key file has no key list')
  const date = /^\d{4}-\d{2}-\d{2}$/
  return o.keys
    .filter((k): k is PublishedKey => !!k && typeof k === 'object' && k.alg === 'Ed25519' && typeof k.kid === 'string' && typeof k.key === 'string')
    .map((k) => ({
      kid: k.kid,
      alg: 'Ed25519' as const,
      key: k.key,
      ...(typeof k.from === 'string' && date.test(k.from) ? { from: k.from } : {}),
      ...(typeof k.until === 'string' && date.test(k.until) ? { until: k.until } : {}),
      ...(k.revoked === true ? { revoked: true } : {}),
    }))
}

/** The DNS TXT value for one key, to publish at _bix.<domain>. */
export function dnsRecord(publicKey: string): string {
  return `v=BIX1; k=ed25519; p=${publicKey}`
}

/** The keys in the TXT records of _bix.<domain>. Records of another kind are skipped. A record with an empty p= revokes nothing and is skipped too. */
export function readDnsRecords(records: string[]): PublishedKey[] {
  const out: PublishedKey[] = []
  for (const r of records) {
    const tags = new Map(r.split(';').map((t) => t.trim().split('=') as [string, string | undefined]).map(([k, ...v]) => [k.trim(), v.join('=').trim()]))
    if (tags.get('v') !== 'BIX1' || tags.get('k') !== 'ed25519') continue
    const p = tags.get('p') ?? ''
    try {
      const pub = unb64u(p)
      if (pub.length === 32) out.push({ kid: keyId(pub), alg: 'Ed25519', key: p })
    } catch {
      // not a key; skip
    }
  }
  return out
}

// ---------------------------------------------------------------------------------------------
// Verification

export type BixResult = 'confirmed' | 'unknown' | 'unsigned' | 'invalid'

export interface SignatureVerdict {
  domain: string
  kid: string
  result: 'confirmed' | 'unknown' | 'invalid'
  /** Why, as a short code: see spec section 7. */
  reason: 'key-published' | 'keys-not-available' | 'signature-broken' | 'key-not-published' | 'key-revoked' | 'key-expired' | 'key-not-yet-valid'
}

export interface Warning {
  code: 'expired' | 'domain-differs' | 'declared-domain-differs' | 'iban-changed-unproven' | 'iban-changed' | 'signer-changed' | 'not-linked' | 'older-revision' | 'same-revision' | 'other-company'
  text: string
}

export interface Verdict {
  result: BixResult
  hash: string
  signatures: SignatureVerdict[]
  warnings: Warning[]
}

/** The host of an e-mail address or a URL, lower case, or '' if there is none. */
function hostOf(s: string | undefined): string {
  if (!s) return ''
  const m = /^https?:\/\/([^/:?#]+)/i.exec(s) ?? /@([^@\s]+)$/.exec(s)
  return m ? m[1].toLowerCase() : ''
}

const within = (host: string, domain: string): boolean => host === domain || host.endsWith(`.${domain}`) || domain.endsWith(`.${host}`)

/**
 * Judge a well-formed file.
 *
 * `published` holds, per signing domain, the keys that domain publishes: a list (possibly
 * empty) when the lookup worked, and null or nothing when it could not be done or the domain
 * publishes no keys. The caller does the lookup; see cli.ts.
 *
 * `today` is YYYY-MM-DD and is the day the judgement is made for.
 *
 * The result of the file: invalid if any signature is invalid; else confirmed if at least one is
 * confirmed; else unknown if there is a signature; else unsigned.
 */
export function verify(file: BixFile, published: Record<string, PublishedKey[] | null | undefined>, today: string): Verdict {
  const hash = payloadHash(file.payload)
  const signatures: SignatureVerdict[] = (file.signatures ?? []).map((s) => {
    const base = { domain: s.domain, kid: s.kid }
    if (!signatureHolds(file, s)) return { ...base, result: 'invalid', reason: 'signature-broken' }
    const keys = published[s.domain]
    if (!keys) return { ...base, result: 'unknown', reason: 'keys-not-available' }
    const k = keys.find((x) => x.kid === s.kid && x.key === s.key)
    if (!k) return { ...base, result: 'invalid', reason: 'key-not-published' }
    if (k.revoked) return { ...base, result: 'invalid', reason: 'key-revoked' }
    if (k.until && today > k.until) return { ...base, result: 'invalid', reason: 'key-expired' }
    if (k.from && s.at.slice(0, 10) < k.from) return { ...base, result: 'invalid', reason: 'key-not-yet-valid' }
    return { ...base, result: 'confirmed', reason: 'key-published' }
  })
  const result: BixResult = !signatures.length ? 'unsigned' : signatures.some((s) => s.result === 'invalid') ? 'invalid' : signatures.some((s) => s.result === 'confirmed') ? 'confirmed' : 'unknown'

  const warnings: Warning[] = []
  const p = file.payload
  if (p.meta.validUntil && today > p.meta.validUntil) warnings.push({ code: 'expired', text: `The file was valid until ${p.meta.validUntil}. Ask for a current one.` })
  const signers = [...new Set((file.signatures ?? []).map((s) => s.domain))]
  if (signers.length) {
    if (p.trust?.domain && !signers.includes(p.trust.domain)) warnings.push({ code: 'declared-domain-differs', text: `The file names ${p.trust.domain} as its domain but is signed by ${signers.join(', ')}.` })
    const hosts = new Set([hostOf(p.channels?.website), hostOf(p.channels?.email), hostOf(p.einvoice?.receive?.email), ...(p.contacts ?? []).map((c) => hostOf(c.email))].filter(Boolean))
    const strangers = [...hosts].filter((h) => !signers.some((d) => within(h, d)))
    if (strangers.length) warnings.push({ code: 'domain-differs', text: `Addresses in the file are at ${strangers.join(', ')}, which is not the signing domain ${signers.join(', ')}.` })
  }
  return { result, hash, signatures, warnings }
}

const ibansOf = (p: BixPayload): string[] => (p.payment?.accounts ?? []).map((a) => a.iban).sort()

/**
 * What a receiver keeps of a file it took data from, to judge the next one (spec section 8).
 * Small enough to store beside the partner's record.
 */
export interface BixHeld {
  hash: string
  revision: number
  name: string
  vatId?: string
  ibans: string[]
  /** "domain|key" of every signature that held. */
  signers: string[]
}

/** The record to keep of a file. */
export function heldOf(file: BixFile): BixHeld {
  const p = file.payload
  return {
    hash: payloadHash(p),
    revision: p.meta.revision,
    name: p.entity.name,
    ...(p.entity.vatId ? { vatId: p.entity.vatId } : {}),
    ibans: ibansOf(p),
    signers: (file.signatures ?? []).filter((s) => signatureHolds(file, s)).map((s) => `${s.domain}|${s.key}`),
  }
}

/**
 * What a receiver should know before a new file replaces the one it holds for the same partner.
 *
 * The protection against a forged "our bank details have changed" is continuity of the signer:
 * the new file must be signed by a key that also signed the held one, or be confirmed by the
 * same domain. A `supersedes` link alone proves nothing, because anyone can copy a hash.
 */
export function compare(held: BixHeld, incoming: BixFile, incomingVerdict: Verdict): Warning[] {
  const out: Warning[] = []
  const b = incoming.payload
  const hash = payloadHash(b)
  const sameCompany = (held.vatId && held.vatId === b.entity.vatId) || held.name === b.entity.name
  if (!sameCompany) out.push({ code: 'other-company', text: `The held file is for ${held.name}, the new one for ${b.entity.name}.` })

  const heldKeys = new Set(held.signers)
  const heldDomains = new Set(held.signers.map((s) => s.split('|')[0]))
  const sameKey = (incoming.signatures ?? []).some((s) => signatureHolds(incoming, s) && heldKeys.has(`${s.domain}|${s.key}`))
  const sameDomainConfirmed = incomingVerdict.signatures.some((s) => s.result === 'confirmed' && heldDomains.has(s.domain))
  const confirmedNow = incomingVerdict.result === 'confirmed'
  const continuity = incomingVerdict.result !== 'invalid' && (sameKey || sameDomainConfirmed)

  const changed = canonical(held.ibans) !== canonical(ibansOf(b))
  if (changed && !continuity && !(confirmedNow && !heldDomains.size)) out.push({ code: 'iban-changed-unproven', text: 'The bank details differ from the file you hold, and the new file is not signed by the same sender. Confirm the change by phone, on a number you already know, before you pay.' })
  else if (changed) out.push({ code: 'iban-changed', text: 'The bank details differ from the file you hold. The new file comes from the same signer.' })
  if (!changed && heldDomains.size && !continuity) out.push({ code: 'signer-changed', text: 'The new file is not signed by the sender of the file you hold.' })

  if (b.meta.revision < held.revision) out.push({ code: 'older-revision', text: `The new file is revision ${b.meta.revision}; you hold revision ${held.revision}.` })
  else if (b.meta.revision === held.revision && held.hash !== hash) out.push({ code: 'same-revision', text: `The new file differs from the one you hold but carries the same revision ${held.revision}.` })
  else if (held.hash !== hash && b.meta.supersedes !== held.hash) out.push({ code: 'not-linked', text: 'The new file does not name the file you hold as its predecessor. A revision may be missing in between.' })
  return out
}

// ---------------------------------------------------------------------------------------------
// vCard export (one way: the tax, payment and trust parts only survive as a note)

const vEscape = (s: string): string => s.replace(/\\/g, '\\\\').replace(/\n/g, '\\n').replace(/,/g, '\\,').replace(/;/g, '\\;')

/** Fold a content line at 75 octets, never inside a character (RFC 6350 section 3.2). */
function vFold(line: string): string {
  const out: string[] = []
  let cur = ''
  let size = 0
  for (const ch of line) {
    const n = utf8.encode(ch).length
    if (size + n > (out.length ? 74 : 75)) {
      out.push(cur)
      cur = ''
      size = 0
    }
    cur += ch
    size += n
  }
  out.push(cur)
  return out.join('\r\n ')
}

/** The company as a vCard 4.0, for address books. */
export function vcard(payload: BixPayload): string {
  const e = payload.entity
  const a = e.address
  const ch = payload.channels ?? {}
  const rc = payload.einvoice?.receive ?? {}
  const acc = (payload.payment?.accounts ?? []).find((x) => x.default) ?? payload.payment?.accounts?.[0]
  const note = [
    e.vatId && `USt-IdNr / VAT ID: ${e.vatId}`,
    e.taxNumber && `Steuernummer / Tax number: ${e.taxNumber}`,
    e.register && `Register: ${[e.register.court, e.register.number].filter(Boolean).join(' ')}`,
    rc.email && `E-Rechnung / E-invoices to: ${rc.email}`,
    rc.leitwegId && `Leitweg-ID: ${rc.leitwegId}`,
    rc.peppolId && `Peppol: ${rc.peppolId}`,
    acc && `IBAN: ${acc.iban}${acc.bic ? `, BIC: ${acc.bic}` : ''}`,
    `BIX: ${payloadHash(payload)}`,
  ].filter(Boolean) as string[]
  const lines = [
    'BEGIN:VCARD',
    'VERSION:4.0',
    'KIND:org',
    `FN:${vEscape(e.tradingName ?? e.name)}`,
    `ORG:${vEscape(e.name)}`,
    `ADR;TYPE=work:;${vEscape([a.line2, a.line3].filter(Boolean).join(', '))};${vEscape(a.line1)};${vEscape(a.city)};${vEscape(a.subdivision ?? '')};${vEscape(a.postCode ?? '')};${vEscape(a.country)}`,
    ch.email && `EMAIL;TYPE=work:${vEscape(ch.email)}`,
    ch.phone && `TEL;TYPE=work,voice;VALUE=uri:tel:${ch.phone.replace(/[^+0-9]/g, '')}`,
    ch.fax && `TEL;TYPE=work,fax;VALUE=uri:tel:${ch.fax.replace(/[^+0-9]/g, '')}`,
    ch.website && `URL:${vEscape(ch.website)}`,
    `NOTE:${vEscape(note.join('\n'))}`,
    `REV:${payload.meta.issued.replace(/-/g, '')}T000000Z`,
    'END:VCARD',
  ].filter(Boolean) as string[]
  return lines.map(vFold).join('\r\n') + '\r\n'
}
