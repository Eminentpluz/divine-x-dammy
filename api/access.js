const crypto = require('crypto');
function sign(value, secret) {
  return crypto.createHmac('sha256', secret).update(value).digest('base64url');
}
module.exports = (req, res) => {
  const secret = process.env.ACCESS_SESSION_SECRET;
  const expectedPin = process.env.SITE_PIN;
  if (!secret || !expectedPin) return res.status(503).json({ error: 'Access protection is not configured.' });
  if (req.method === 'GET') {
    const token = (req.headers.cookie || '').split(';').map(v => v.trim()).find(v => v.startsWith('dd_access='));
    if (!token) return res.status(401).json({ authorized: false });
    const value = token.slice('dd_access='.length);
    const [expires, mac] = value.split('.');
    const expected = sign('divine-dammy:' + expires, secret);
    const valid = expires && mac && Number(expires) > Date.now() && mac.length === expected.length &&
      crypto.timingSafeEqual(Buffer.from(mac), Buffer.from(expected));
    if (!valid) return res.status(401).json({ authorized: false });
    return res.status(200).json({ authorized: true });
  }
  if (req.method !== 'POST') { res.setHeader('Allow', 'GET, POST'); return res.status(405).json({ error: 'Method not allowed.' }); }
  const pin = req.body && typeof req.body.pin === 'string' ? req.body.pin : '';
  if (!/^\\d{4}$/.test(pin) || pin !== expectedPin) return res.status(401).json({ authorized: false });
  const expires = String(Date.now() + 7 * 24 * 60 * 60 * 1000);
  const mac = sign('divine-dammy:' + expires, secret);
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Set-Cookie', 'dd_access=' + expires + '.' + mac + '; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=604800');
  return res.status(200).json({ authorized: true });
};
