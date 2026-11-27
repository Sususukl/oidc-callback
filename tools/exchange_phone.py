import base64, getpass, hashlib, json, sys, urllib.request, urllib.error, urllib.parse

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

CLIENT_ID = '9257673894'
REDIRECT = 'https://sususukl.github.io/oidc-callback/callback.html'

print('=== Telegram OIDC exchange - phone (Termux) test ===')
code = input('Paste authorization code: ').strip()
verifier = input('Paste code_verifier: ').strip()
secret = getpass.getpass('Paste client secret (input hidden): ').strip()
nonce = input('Paste expected nonce (optional, Enter to skip): ').strip()
print('lengths -> code:', len(code), '| verifier:', len(verifier), '| secret:', len(secret))

params = {
    'grant_type': 'authorization_code',
    'code': code,
    'redirect_uri': REDIRECT,
    'client_id': CLIENT_ID,
}
if verifier:
    params['code_verifier'] = verifier
body = urllib.parse.urlencode(params).encode()
req = urllib.request.Request('https://oauth.telegram.org/token', data=body, method='POST')
req.add_header('Authorization', 'Basic ' + base64.b64encode((CLIENT_ID + ':' + secret).encode()).decode())
req.add_header('Content-Type', 'application/x-www-form-urlencoded')
try:
    with urllib.request.urlopen(req, timeout=30) as r:
        status = r.status
        raw = r.read().decode('utf-8', 'replace')
except urllib.error.HTTPError as e:
    status = e.code
    raw = e.read().decode('utf-8', 'replace')
print('HTTP status:', status)
try:
    data = json.loads(raw)
except Exception:
    print('Non-JSON response body (first 500 chars):', raw[:500])
    sys.exit(0)
if 'error' in data:
    print('ERROR response:', json.dumps(data, indent=2))
    sys.exit(0)
print('token_type:', data.get('token_type'))
print('expires_in:', data.get('expires_in'))
at = data.get('access_token', '')
print('access_token: present =', bool(at), '| length:', len(at))
idt = data.get('id_token', '')
parts = idt.split('.')
if len(parts) != 3:
    print('id_token malformed')
    sys.exit(0)
header = b64url_json(parts[0])
payload = b64url_json(parts[1])
print('id_token header:', json.dumps(header, indent=2))
print('claims present:', sorted(payload.keys()))
print('id_token payload (personal values masked):', json.dumps(redact(payload), indent=2))
if 'iat' in payload and 'exp' in payload:
    print('lifetime exp-iat:', payload['exp'] - payload['iat'], 'seconds')
print('iss ok:', payload.get('iss') == 'https://oauth.telegram.org')
print('aud:', payload.get('aud'), '| matches client_id:', payload.get('aud') == CLIENT_ID)
if nonce:
    print('nonce in token present:', 'nonce' in payload, '| matches expected:', payload.get('nonce') == nonce)
else:
    print('nonce in token:', payload.get('nonce'))
alg = header.get('alg')
kid = header.get('kid')
if alg == 'RS256':
    jwks = json.loads(urllib.request.urlopen('https://oauth.telegram.org/.well-known/jwks.json', timeout=30).read())
    key = next((k for k in jwks.get('keys', []) if k.get('kid') == kid), None)
    if not key:
        print('SIGNATURE: key not found in JWKS for kid', kid)
    else:
        n = int.from_bytes(b64url_decode(key['n']), 'big')
        e = int.from_bytes(b64url_decode(key['e']), 'big')
        sig = int.from_bytes(b64url_decode(parts[2]), 'big')
        k = (n.bit_length() + 7) // 8
        m = pow(sig, e, n)
        em = m.to_bytes(k, 'big')
        digest = hashlib.sha256((parts[0] + '.' + parts[1]).encode()).digest()
        prefix = bytes.fromhex('3031300d060960864801650304020105000420')
        t = prefix + digest
        expected = b'\x00\x01' + b'\xff' * (k - len(t) - 3) + b'\x00' + t
        print('SIGNATURE (RS256 vs live JWKS):', 'VERIFIED' if em == expected else 'FAILED')
else:
    print('SIGNATURE: skipped, alg =', alg)
