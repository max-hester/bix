#!/usr/bin/env python3
"""A second implementation of the BIX 1.0 core, in plain Python with no packages.

It recomputes the canonical form, the content hash, the default file name and the signed
message of every case in vectors.json, and checks every signature with the Ed25519 reference
code of RFC 8032. If this file and the TypeScript tool agree, the spec can be implemented twice.
"""
import base64
import hashlib
import json
import os
import re
import sys
import unicodedata


def canonical(v):
    if v is None:
        return 'null'
    if v is True:
        return 'true'
    if v is False:
        return 'false'
    if isinstance(v, int):
        if abs(v) > 2 ** 53 - 1:
            raise ValueError('number too large')
        return str(v)
    if isinstance(v, float):
        raise ValueError('fractions have no canonical form')
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, list):
        return '[' + ','.join(canonical(x) for x in v) + ']'
    if isinstance(v, dict):
        keys = sorted(v.keys(), key=lambda k: k.encode('utf-16-be'))
        return '{' + ','.join(json.dumps(k, ensure_ascii=False) + ':' + canonical(v[k]) for k in keys) + '}'
    raise ValueError('no canonical form')


def payload_hash(payload):
    return hashlib.sha256(canonical(payload).encode('utf-8')).hexdigest()


TRANSLIT = {'ä': 'ae', 'ö': 'oe', 'ü': 'ue', 'Ä': 'Ae', 'Ö': 'Oe', 'Ü': 'Ue', 'ß': 'ss', 'æ': 'ae', 'Æ': 'Ae',
            'ø': 'o', 'Ø': 'O', 'œ': 'oe', 'Œ': 'Oe', 'ł': 'l', 'Ł': 'L', 'đ': 'd', 'Đ': 'D'}


def name_slug(name):
    s = ''.join(TRANSLIT.get(ch, ch) for ch in unicodedata.normalize('NFC', name))
    s = ''.join(ch for ch in unicodedata.normalize('NFKD', s) if not 0x300 <= ord(ch) <= 0x36f)
    s = re.sub(r'[^A-Za-z0-9]+', '-', s).strip('-')[:60].rstrip('-')
    return s or 'bix'


def file_name(payload):
    return name_slug(payload['entity']['name']) + '-' + payload_hash(payload)[:8] + '.bix'


def unb64u(s):
    return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))


def signed_message(h, sig):
    head = {'alg': sig['alg'], 'at': sig['at'], 'domain': sig['domain'], 'hash': h, 'key': sig['key'], 'kid': sig['kid']}
    return ('BIX1\n' + canonical(head)).encode('utf-8')


# --- Ed25519 verification, after RFC 8032 section 6 ---------------------------------------
P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def point_add(a, b):
    A = (a[1] - a[0]) * (b[1] - b[0]) % P
    B = (a[1] + a[0]) * (b[1] + b[0]) % P
    C = 2 * a[3] * b[3] * D % P
    Dd = 2 * a[2] * b[2] % P
    E, F, G, H = B - A, Dd - C, Dd + C, B + A
    return (E * F % P, G * H % P, F * G % P, E * H % P)


def point_mul(s, pt):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = point_add(q, pt)
        pt = point_add(pt, pt)
        s >>= 1
    return q


def point_equal(a, b):
    return (a[0] * b[2] - b[0] * a[2]) % P == 0 and (a[1] * b[2] - b[1] * a[2]) % P == 0


def recover_x(y, sign):
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P)
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


G_Y = 4 * pow(5, P - 2, P) % P
G_X = recover_x(G_Y, 0)
BASE = (G_X, G_Y, 1, G_X * G_Y % P)


def decompress(b):
    if len(b) != 32:
        return None
    y = int.from_bytes(b, 'little')
    sign = y >> 255
    y &= (1 << 255) - 1
    x = recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % P)


def ed25519_verify(public, msg, sig):
    if len(public) != 32 or len(sig) != 64:
        return False
    A = decompress(public)
    R = decompress(sig[:32])
    s = int.from_bytes(sig[32:], 'little')
    if A is None or R is None or s >= L:
        return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + public + msg).digest(), 'little') % L
    return point_equal(point_mul(s, BASE), point_add(R, point_mul(h, A)))


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, 'vectors.json'), encoding='utf-8') as f:
        vectors = json.load(f)
    bad = 0

    def check(ok, what):
        nonlocal bad
        if not ok:
            bad += 1
            print('FAIL ' + what)

    for c in vectors['cases']:
        n = c['name']
        check(canonical(c['payload']) == c['canonical'], n + ': canonical form')
        h = payload_hash(c['payload'])
        check(h == c['hash'], n + ': hash')
        check(file_name(c['payload']) == c['fileName'], n + ': file name')
        s = c['signature']
        msg = signed_message(h, s)
        check(msg.hex() == c['signedMessageHex'], n + ': signed message')
        pub = unb64u(s['key'])
        check(hashlib.sha256(pub).hexdigest()[:16] == s['kid'], n + ': key id')
        check(ed25519_verify(pub, msg, unb64u(s['sig'])), n + ': signature')
        check(not ed25519_verify(pub, msg + b'x', unb64u(s['sig'])), n + ': signature must not fit other bytes')
    print('python: %d vectors, %s' % (len(vectors['cases']), 'all reproduced' if not bad else '%d failures' % bad))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
