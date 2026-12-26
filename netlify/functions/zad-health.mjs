import { cert, getApps, initializeApp } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';
import { getAppCheck } from 'firebase-admin/app-check';
import { getFirestore, FieldValue } from 'firebase-admin/firestore';
import { createHash } from 'node:crypto';

const reply=(status,body)=>Response.json(body,{status,headers:{'Cache-Control':'no-store'}});
export default async function handler(req) {
  if(req.method!=='POST')return reply(405,{success:false});
  const {ZAD_ADMIN_JSON,ZAD_APP_IDS}=process.env;
  if(!ZAD_ADMIN_JSON||!ZAD_APP_IDS)return reply(503,{success:false});
  const proof=req.headers.get('x-firebase-appcheck'),bearer=req.headers.get('authorization')||'';
  if(!proof||!bearer.startsWith('Bearer '))return reply(401,{success:false});
  try{
    const app=getApps()[0]??initializeApp({credential:cert(JSON.parse(ZAD_ADMIN_JSON))});
    const checked=await getAppCheck(app).verifyToken(proof).catch(()=>null);
    if(!checked||!ZAD_APP_IDS.split(',').map(v=>v.trim()).includes(checked.appId))return reply(403,{success:false});
    const user=await getAuth(app).verifyIdToken(bearer.slice(7),true).catch(()=>null);
    if(!user||user.admin===true)return reply(403,{success:false});
    const raw=await req.text();
    if(raw.length>512)return reply(400,{success:false});
    const body=JSON.parse(raw);
    if(!['flutter_error','uncaught_error','slow_frames'].includes(body?.kind)||
      !Number.isInteger(body.durationMs)||body.durationMs<0||body.durationMs>30000)return reply(400,{success:false});
    const db=getFirestore(app);
    const window=Math.floor(Date.now()/300000);
    const eventId=createHash('sha256').update([user.uid,body.kind,window].join(':')).digest('hex');
    const ref=db.collection('admin_health_events').doc(eventId);
    const profile=db.collection('users').doc(user.uid);
    const result=await db.runTransaction(async tx=>{
      const [p,s]=await tx.getAll(profile,ref);
      const d=p.data();
      if(!d||d.status!=='active'||!['customer','trader'].includes(d.role))return 403;
      if(s.exists)return 200;
      tx.create(ref,{uid:user.uid,accountName:String(d.name||'').slice(0,160),role:d.role,
        kind:body.kind,screen:d.role==='customer'?'تطبيق العميل':'تطبيق التاجر',
        severity:body.kind==='slow_frames'?'warning':'error',durationMs:body.durationMs,
        createdAt:FieldValue.serverTimestamp()});
      return 200;
    });
    return reply(result,{success:result===200});
  }catch(err){
    if(err instanceof SyntaxError)return reply(400,{success:false});
    return reply(503,{success:false});
  }
}
