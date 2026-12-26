import { getFirestore, FieldValue } from 'firebase-admin/firestore';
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
    const body = await req.json().catch(()=>null);
    if (!body || !['suspend','restore'].includes(body.action) ||
        typeof body.uid !== 'string' || !/^[a-zA-Z0-9_-]{1,128}$/.test(body.uid) ||
        typeof body.reason !== 'string' || !body.reason.trim() || body.reason.length>200) return reply(400);
    if(ids.includes(body.uid)) return reply(403);
    const target=await auth.getUser(body.uid);
    if(target.disabled || target.customClaims?.admin===true) return reply(403);
    const db=getFirestore(app);
    const ref=db.collection('users').doc(body.uid);
    const log=db.collection('admin_audit_logs').doc();
    const stop=body.action==='suspend';
    const result=await db.runTransaction(async tx=>{
      const profile=(await tx.get(ref)).data();
      if(!profile || !['customer','trader'].includes(profile.role) ||
        profile.status!==(stop?'active':'suspended') ||
        (!stop && profile.zadHold!==true)) return 409;
      const status=stop?'suspended':'active';
      tx.update(ref,{status,zadHold:stop});
      tx.create(log,{actorUid:token.uid,
        actorName:current.displayName?.split('|').pop() || token.uid,
        action:stop?'إيقاف التعاملات':'استئناف التعاملات',
        targetUid:body.uid,details:(profile.name||body.uid)+' — '+body.reason.trim(),
        before:profile.status,after:status,createdAt:FieldValue.serverTimestamp()});
      return 200;
    });
    return reply(result,{success:result===200});
  } catch (err) {
    if (['auth/user-disabled','auth/user-not-found','auth/id-token-revoked'].includes(err?.code)) return reply(403);
    return reply(503);
  }
}
