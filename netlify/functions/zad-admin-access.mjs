import { cert, getApps, initializeApp } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';
import { getAppCheck } from 'firebase-admin/app-check';

const reply = (status, data = {}) => Response.json(data, {
  status, headers: {'Cache-Control':'private, no-store'}
});

export default async function handler(req) {
  if (req.method !== 'POST') return reply(405);
  const {ZAD_ADMIN_JSON, ZAD_APP_IDS, ZAD_ADMIN_UIDS} = process.env;
  const ids = (ZAD_ADMIN_UIDS || '').split(',').map(s => s.trim());
  const apps = (ZAD_APP_IDS || '').split(',').map(s => s.trim()).filter(Boolean);
  if (!ZAD_ADMIN_JSON || !apps.length || ids.length !== 2 ||
      ids.some(s => !s || s.length > 128) || ids[0] === ids[1]) return reply(503);
  const bearer = req.headers.get('authorization') || '';
  const proof = req.headers.get('x-firebase-appcheck');
  if (!bearer.startsWith('Bearer ') || !proof) return reply(401);
  try {
    const app = getApps()[0] ?? initializeApp({credential:cert(JSON.parse(ZAD_ADMIN_JSON))});
    const checked = await getAppCheck(app).verifyToken(proof);
    if (!apps.includes(checked.appId)) return reply(401);
    const auth = getAuth(app);
    const token = await auth.verifyIdToken(bearer.slice(7), true);
    if (token.admin !== true || !ids.includes(token.uid)) return reply(403);
    const current = await auth.getUser(token.uid);
    if (current.disabled || current.customClaims?.admin !== true) return reply(403);
    return reply(200, {allowed:true, uid:token.uid});
  } catch (err) {
    if (['auth/user-disabled','auth/user-not-found','auth/id-token-revoked'].includes(err?.code)) return reply(403);
    return reply(503);
  }
}
