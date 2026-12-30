// 憲盾 Express 中介層範例
const net = require('net'), crypto = require('crypto');

function createShield({ service = 'web', sock = '/run/charter-shield/hook.sock', failClosed = false, callbackKey = '' } = {}) {
  const fpKey = crypto.randomBytes(32);
  let revoked = [];
  const ask = (m) => new Promise((res) => {
    let buf = '';
    const c = net.createConnection(sock, () => c.write(JSON.stringify({ service, ...m }) + '\n'));
    c.setTimeout(3000, () => { c.destroy(); res(null); });
    c.on('data', (d) => { buf += d; if (buf.includes('\n')) { c.end(); try { res(JSON.parse(buf)); } catch { res(null); } } });
    c.on('error', () => res(null)); c.on('close', () => res(null));
  });
  const cookie = (req) => ((/(?:^|;\s*)shield_dev=([^;]+)/.exec(req.headers.cookie || '') || [])[1] || '').slice(0, 256);
  return {
    // app.post('/login', express.urlencoded(), shield.login(verify))
    login: (verify) => async (req, res, next) => {
      const ip = req.ip.replace(/^::ffff:/, ''), user = String((req.body || {}).user || '').slice(0, 128), pw = String((req.body || {}).password || '');
      let device = cookie(req);
      const r = await ask({ op: 'check', ip, user, device });
      if (r ? !r.allow : failClosed) return res.status(429).send('try later');
      const ok = !!(await verify(user, pw));
      device = device || crypto.randomBytes(32).toString('base64url');
      const m = { op: 'report', ip, user, success: ok, device };
      if (!ok && pw) m.pwfp = crypto.createHmac('sha256', fpKey).update(user + '\0' + pw).digest('hex');
      await ask(m);
      if (!ok) return res.status(401).send('denied');
      res.cookie('shield_dev', device, { httpOnly: true, secure: true, sameSite: 'lax', maxAge: 7776000000 });
      next();
    },
    // app.post('/charter_shield/revoke', express.raw({ type: 'application/json' }), shield.callback)
    callback: (req, res) => {
      if (!Buffer.isBuffer(req.body)) return res.sendStatus(403);
      const want = crypto.createHmac('sha256', callbackKey).update(req.body).digest();
      const got = Buffer.from(String(req.headers['x-shield-signature'] || ''), 'hex');
      if (!callbackKey || got.length !== want.length || !crypto.timingSafeEqual(got, want)) return res.sendStatus(403);
      revoked.push(JSON.parse(req.body)); res.sendStatus(204);
    },
    isRevoked: (user, ip, issuedAt) => revoked.some((e) => issuedAt <= e.at && (e.src === ip || e.accounts.includes(user))),
  };
}
module.exports = { createShield };
