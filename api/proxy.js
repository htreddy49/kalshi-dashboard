const crypto = require('crypto');

const API_KEY_ID = process.env.KALSHI_API_KEY_ID;
const PRIVATE_KEY_PEM = process.env.KALSHI_PRIVATE_KEY;
const KALSHI_BASE = 'https://external-api.kalshi.com';
const PATH_PREFIX = '/trade-api/v2';

function authHeaders(method, signPath) {
  const ts = String(Date.now());
  const message = ts + method.toUpperCase() + signPath;
  const sign = crypto.createSign('SHA256');
  sign.update(message);
  const sig = sign.sign({
    key: PRIVATE_KEY_PEM,
    padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
    saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST,
  }, 'base64');
  return {
    'KALSHI-ACCESS-KEY': API_KEY_ID,
    'KALSHI-ACCESS-SIGNATURE': sig,
    'KALSHI-ACCESS-TIMESTAMP': ts,
    'Content-Type': 'application/json',
  };
}

module.exports = async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', '*');
  if (req.method === 'OPTIONS') { res.status(200).end(); return; }

  // Strip /api/kalshi prefix to get the Kalshi path
  const kalshiPath = req.url.replace(/^\/api\/kalshi/, '') || '/';
  const pathOnly = kalshiPath.split('?')[0];
  const signPath = PATH_PREFIX + pathOnly;
  const headers = authHeaders(req.method, signPath);

  const url = `${KALSHI_BASE}${PATH_PREFIX}${kalshiPath}`;
  try {
    const response = await fetch(url, { headers });
    const data = await response.text();
    res.status(response.status).setHeader('Content-Type', 'application/json').end(data);
  } catch (e) {
    res.status(502).json({ error: e.message });
  }
};
