from __future__ import annotations
import base64, json, os, time
from http.server import BaseHTTPRequestHandler
from urllib.error import HTTPError
from urllib.parse import urlparse
from urllib.request import Request as URLRequest, urlopen
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding

KALSHI_BASE    = 'https://external-api.kalshi.com/trade-api/v2'
KALSHI_V2_PATH = '/trade-api/v2'
PROXY_PREFIX   = '/api/kalshi'
API_KEY_ID     = os.environ.get('KALSHI_API_KEY_ID', '').strip()

def _load_key():
    pem = os.environ.get('KALSHI_PRIVATE_KEY', '').strip()
    if not pem: return None
    if not pem.startswith('-----'):
        pem = base64.b64decode(pem).decode('utf-8')
    return serialization.load_pem_private_key(pem.encode('utf-8'), password=None)

try:
    _KEY = _load_key()
except Exception as e:
    _KEY = None
    print(f'[proxy] Key load error: {e}')

def _auth_headers(method, full_path):
    if not _KEY or not API_KEY_ID: return {}
    ts = str(int(time.time() * 1000))
    message = (ts + method.upper() + full_path).encode('utf-8')
    sig = _KEY.sign(message, asym_padding.PSS(
        mgf=asym_padding.MGF1(hashes.SHA256()),
        salt_length=asym_padding.PSS.DIGEST_LENGTH,
    ), hashes.SHA256())
    return {
        'KALSHI-ACCESS-KEY':       API_KEY_ID,
        'KALSHI-ACCESS-SIGNATURE': base64.b64encode(sig).decode('utf-8'),
        'KALSHI-ACCESS-TIMESTAMP': ts,
        'Content-Type': 'application/json',
    }

class handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args): print(f'[proxy] {fmt % args}')
    def _cors(self):
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Headers', '*')
    def do_OPTIONS(self):
        self.send_response(204); self._cors(); self.end_headers()
    def do_GET(self):
        parsed = urlparse(self.path)
        kalshi_path = parsed.path[len(PROXY_PREFIX):] if parsed.path.startswith(PROXY_PREFIX) else parsed.path
        if not kalshi_path.startswith('/'): kalshi_path = '/' + kalshi_path
        sign_path  = KALSHI_V2_PATH + kalshi_path
        qs         = ('?' + parsed.query) if parsed.query else ''
        kalshi_url = KALSHI_BASE + kalshi_path + qs
        headers = _auth_headers('GET', sign_path)
        headers['User-Agent'] = 'kalshi-live-dashboard/1.0'
        try:
            req = URLRequest(kalshi_url, headers=headers)
            with urlopen(req, timeout=10) as resp:
                body = resp.read()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self._cors(); self.end_headers(); self.wfile.write(body)
        except HTTPError as e:
            body = e.read()
            print(f'[proxy] Kalshi {e.code}: {body.decode("utf-8", errors="replace")}')
            self.send_response(e.code)
            self.send_header('Content-Type', 'application/json')
            self._cors(); self.end_headers(); self.wfile.write(body)
        except Exception as e:
            err = json.dumps({'error': str(e)}).encode()
            self.send_response(502)
            self.send_header('Content-Type', 'application/json')
            self._cors(); self.end_headers(); self.wfile.write(err)
