import base64, getpass, gzip, hashlib, json, sys, urllib.request

def b64url_decode(s):
    s += '=' * (-len(s) % 4)
    return base64.urlsafe_b64decode(s)

def b64url_json(s):
    return json.loads(b64url_decode(s))

def short_hash(v):
    return hashlib.sha256(str(v).encode()).hexdigest()[:12]

PRINTABLE_STRINGS = {'iss', 'aud', 'nonce'}
def redact(payload):
    out = {}
    for k, v in payload.items():
        if isinstance(v, str) and k not in PRINTABLE_STRINGS:
            if k == 'phone_number':
                out[k] = '***' + v[-3:] + ' (sha256:' + short_hash(v) + ')'
            else:
                out[k] = v[:1] + '*** (sha256:' + short_hash(v) + ')'
        else:
            out[k] = v
    return out

CURVES = {
    'P-256': dict(
        p=0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff,
        a=0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc,
        b=0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b,
        gx=0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
        gy=0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5,
        n=0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551),
    'secp256k1': dict(
        p=0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f,
        a=0,
        b=7,
        gx=0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798,
        gy=0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8,
        n=0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141),
}

def ec_add(P, Q, c):
    if P is None: return Q
    if Q is None: return P
    p, a = c['p'], c['a']
    x1, y1 = P; x2, y2 = Q
    if x1 == x2 and (y1 + y2) % p == 0: return None
    if P == Q:
        l = (3 * x1 * x1 + a) * pow(2 * y1, -1, p) % p
    else:
        l = (y2 - y1) * pow((x2 - x1) % p, -1, p) % p
    x3 = (l * l - x1 - x2) % p
    y3 = (l * (x1 - x3) - y1) % p
    return (x3, y3)

def ec_mul(k, P, c):
    R = None
    while k:
        if k & 1: R = ec_add(R, P, c)
        P = ec_add(P, P, c)
        k >>= 1
    return R

def ecdsa_verify(key, signing_input, sig_bytes):
    c = CURVES[key['crv']]
    x = int.from_bytes(b64url_decode(key['x']), 'big')
    y = int.from_bytes(b64url_decode(key['y']), 'big')
    if len(sig_bytes) != 64: return False
    r = int.from_bytes(sig_bytes[:32], 'big')
    s = int.from_bytes(sig_bytes[32:64], 'big')
    n = c['n']
    if not (1 <= r < n and 1 <= s < n): return False
    z = int.from_bytes(hashlib.sha256(signing_input).digest(), 'big')
    w = pow(s, -1, n)
    P = ec_add(ec_mul(z * w % n, (c['gx'], c['gy']), c), ec_mul(r * w % n, (x, y), c), c)
    return P is not None and P[0] % n == r

ED_Q = 2**255 - 19
ED_D = (-121665 * pow(121666, -1, ED_Q)) % ED_Q
ED_L = 2**252 + 27742317777372353535851937790883648493
ED_I = pow(2, (ED_Q - 1) // 4, ED_Q)

def ed_decode_point(data):
    y = int.from_bytes(data, 'little') & (2**255 - 1)
    sign = (int.from_bytes(data, 'little') >> 255) & 1
    xx = (y * y - 1) * pow(ED_D * y * y + 1, -1, ED_Q) % ED_Q
    x = pow(xx, (ED_Q + 3) // 8, ED_Q)
    if (x * x - xx) % ED_Q != 0: x = x * ED_I % ED_Q
    if x & 1 != sign: x = ED_Q - x
    return (x, y)

def ed_add(P, Q):
    x1, y1 = P; x2, y2 = Q
    t = ED_D * x1 * x2 * y1 * y2 % ED_Q
    return ((x1 * y2 + y1 * x2) * pow(1 + t, -1, ED_Q) % ED_Q,
            (y1 * y2 + x1 * x2) * pow(1 - t, -1, ED_Q) % ED_Q)

def ed_mul(k, P):
    R = (0, 1)
    while k:
        if k & 1: R = ed_add(R, P)
        P = ed_add(P, P)
        k >>= 1
    return R

def ed25519_verify(key, signing_input, sig_bytes):
    if len(sig_bytes) != 64: return False
    A_bytes = b64url_decode(key['x'])
    R_bytes, S = sig_bytes[:32], int.from_bytes(sig_bytes[32:], 'little')
    if S >= ED_L: return False
    A = ed_decode_point(A_bytes)
    R = ed_decode_point(R_bytes)
    by = 4 * pow(5, -1, ED_Q) % ED_Q
    bx = ed_decode_point(b'\x58' + b'\x66' * 31)[0]
    B = (bx, by)
    h = int.from_bytes(hashlib.sha512(R_bytes + A_bytes + signing_input).digest(), 'little') % ED_L
    return ed_mul(S, B) == ed_add(R, ed_mul(h, A))

print('=== Telegram OIDC id_token verification - phone (Termux) ===')
token = getpass.getpass('Paste id_token (input hidden): ').strip()
nonce = input('Paste expected nonce (optional, Enter to skip): ').strip()
parts = token.split('.')
if len(parts) != 3:
    print('id_token malformed: expected 3 parts, got', len(parts))
    sys.exit(0)
header = b64url_json(parts[0])
payload = b64url_json(parts[1])
print('id_token header:', json.dumps(header, indent=2))
print('claims present:', sorted(payload.keys()))
print('id_token payload (personal values masked):', json.dumps(redact(payload), indent=2))
if 'iat' in payload and 'exp' in payload:
    print('lifetime exp-iat:', payload['exp'] - payload['iat'], 'seconds')
print('iss ok:', payload.get('iss') == 'https://oauth.telegram.org')
print('aud:', payload.get('aud'),
      '| bot A (9257673894):', payload.get('aud') == '9257673894',
      '| bot B (9206106915):', payload.get('aud') == '9206106915')
if nonce:
    print('nonce in token present:', 'nonce' in payload, '| matches expected:', payload.get('nonce') == nonce)
else:
    print('nonce in token:', payload.get('nonce'))
alg = header.get('alg')
kid = header.get('kid')
signing_input = (parts[0] + '.' + parts[1]).encode()
sig_bytes = b64url_decode(parts[2])
raw = urllib.request.urlopen('https://oauth.telegram.org/.well-known/jwks.json', timeout=30).read()
if raw[:2] == b'\x1f\x8b':
    raw = gzip.decompress(raw)
jwks = json.loads(raw)
key = next((k for k in jwks.get('keys', []) if k.get('kid') == kid), None)
if not key:
    print('SIGNATURE: key not found in JWKS for kid', kid)
elif alg == 'RS256':
    n = int.from_bytes(b64url_decode(key['n']), 'big')
    e = int.from_bytes(b64url_decode(key['e']), 'big')
    sig = int.from_bytes(sig_bytes, 'big')
    k = (n.bit_length() + 7) // 8
    m = pow(sig, e, n)
    em = m.to_bytes(k, 'big')
    digest = hashlib.sha256(signing_input).digest()
    prefix = bytes.fromhex('3031300d060960864801650304020105000420')
    t = prefix + digest
    expected = b'\x00\x01' + b'\xff' * (k - len(t) - 3) + b'\x00' + t
    print('SIGNATURE (RS256 vs live JWKS):', 'VERIFIED' if em == expected else 'FAILED')
elif alg in ('ES256', 'ES256K'):
    ok = ecdsa_verify(key, signing_input, sig_bytes)
    print('SIGNATURE (' + alg + ' vs live JWKS):', 'VERIFIED' if ok else 'FAILED')
elif alg == 'EdDSA':
    ok = ed25519_verify(key, signing_input, sig_bytes)
    print('SIGNATURE (EdDSA vs live JWKS):', 'VERIFIED' if ok else 'FAILED')
else:
    print('SIGNATURE: skipped, alg =', alg)
