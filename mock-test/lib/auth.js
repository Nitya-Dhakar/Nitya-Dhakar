// Admin login. The password comes from the ADMIN_PASSWORD environment variable.
// When running locally without it, the password is "admin123". On Vercel, login is refused
// until ADMIN_PASSWORD is set.
import crypto from 'node:crypto';
import { HttpError } from './http.js';

const SESSION_MS = 12 * 60 * 60 * 1000;

export function adminPassword() {
  if (process.env.ADMIN_PASSWORD) return process.env.ADMIN_PASSWORD;
  return process.env.VERCEL ? null : 'admin123';
}

const sha = s => crypto.createHash('sha256').update(String(s)).digest();
const secret = () => process.env.SESSION_SECRET || 'mock-test:' + adminPassword();
const sign = s => crypto.createHmac('sha256', secret()).update(s).digest('base64url');

export function checkPassword(p) {
  const real = adminPassword();
  if (!real) throw new HttpError(503, 'Admin password is not set. Add ADMIN_PASSWORD in Vercel → Settings → Environment Variables, then redeploy.');
  return typeof p === 'string' && crypto.timingSafeEqual(sha(p), sha(real));
}

export function makeToken() {
  const exp = String(Date.now() + SESSION_MS);
  return exp + '.' + sign(exp);
}

export function requireAdmin(request) {
  const h = request.headers.get('authorization') || '';
  const t = h.startsWith('Bearer ') ? h.slice(7) : '';
  const [exp, sig] = t.split('.');
  const ok = adminPassword() && exp && sig && Number(exp) > Date.now() &&
    crypto.timingSafeEqual(sha(sig), sha(sign(exp)));
  if (!ok) throw new HttpError(401, 'Please log in again.');
}
