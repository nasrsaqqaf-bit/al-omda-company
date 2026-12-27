import { cert, getApps, initializeApp } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';
import { getAppCheck } from 'firebase-admin/app-check';
import { FieldPath, FieldValue, getFirestore, Timestamp } from 'firebase-admin/firestore';

const reply = (status, data) => Response.json(data, {
  status, headers: {'Cache-Control':'private, no-store'}
});
const reject = (status, error) => { throw Object.assign(new Error(error), {status, error}); };
const guard = (ok, error = 'INPUT', status = 400) => { if (!ok) reject(status, error); };
const id = v => typeof v === 'string' && v.length > 0 && v.length <= 150 && !/[\/]/.test(v) && v !== '.' && v !== '..';
const string = (v, max, required = true) => typeof v === 'string' && v.trim().length <= max && (!required || v.trim().length > 0);
const integer = (v, min, max) => Number.isSafeInteger(v) && v >= min && v <= max;
const time = () => FieldValue.serverTimestamp();
const version = s => s.exists ? (s.updateTime.seconds + ':' + s.updateTime.nanoseconds) : '';
const orderStates = {
  pending:['accepted','cancelled'], accepted:['preparing','cancelled'],
  preparing:['out_for_delivery','cancelled'], out_for_delivery:['delivered','cancelled'],
  delivered:[], cancelled:[]
};
const orderLabels = {pending:'قيد الانتظار',accepted:'تم القبول',preparing:'قيد التجهيز',out_for_delivery:'في الطريق',delivered:'تم التوصيل',cancelled:'ملغى'};
const jsonValue = v => {
  if (v instanceof Timestamp) return v.toDate().toISOString();
  if (v instanceof Date) return v.toISOString();
  if (Array.isArray(v)) return v.map(jsonValue);
  if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k,val])=>[k,jsonValue(val)]));
  return v;
};
const asRow = d => ({...jsonValue(d.data()), id:d.id, version:version(d)});
const listCollections = {
  products:'products', orders:'orders', support:'support_tickets',
  expenses:'admin_expenses', campaigns:'admin_campaigns',
  whatsapp:'admin_whatsapp_events', health:'admin_health_events'
};
const textFields = ['manufacturer','brand','size','origin','barcode','ingredients','nutrition','storage','description'];
const day = 86400000;
function period(days) {
  const now = Date.now(), y = new Date(now + 3 * 3600000);
  const midnight = Date.UTC(y.getUTCFullYear(),y.getUTCMonth(),y.getUTCDate()) - 3 * 3600000;
  return [Timestamp.fromMillis(midnight - (days-1)*day), Timestamp.fromMillis(now)];
}


// سجل واتساب في D1: الاستعلام بين الخوادم فقط، بعد التحقق من المدير.
const WA_REPORT_URL = 'https://zad-otp.nasrsaqqaf.workers.dev/wa-report';
const waStatuses = ['accepted','sent','delivered','read','failed','unknown'];
const waCursor = v => typeof v === 'string' && /^[0-9]{1,15}$/.test(v);
const waAmount = v => typeof v === 'number' && Number.isFinite(v) && v >= 0;
const waRow = r => {
  guard(r && waCursor(r.id) && typeof r.phone==='string' && /^9677[0-9]{8}$/.test(r.phone)
    && string(r.purpose,100) && waStatuses.includes(r.status)
    && typeof r.createdAt==='string' && Number.isFinite(Date.parse(r.createdAt))
    && (r.estimatedCostUsd===null || waAmount(r.estimatedCostUsd))
    && (r.billedCostUsd===null || waAmount(r.billedCostUsd)), 'WA_RESPONSE', 502);
  return {id:r.id,phone:r.phone,purpose:r.purpose,status:r.status,
    estimatedCostUsd:r.estimatedCostUsd,billedCostUsd:r.billedCostUsd,createdAt:r.createdAt};
};
const waCosts = (v,count) => {
  guard(v && integer(v.known,0,count) && waAmount(v.total), 'WA_RESPONSE', 502);
  return {known:v.known,total:v.total};
};
// Only allow normalized Meta analytics; never forward raw Graph responses.
const metaErrors = new Set(['META_CONFIG','META_API','META_RESPONSE','META_PAGINATION',
  'META_PHONE_MISMATCH','META_UNAVAILABLE','META_TIMEOUT','META_REDIRECT','META_NON_JSON','META_NETWORK']);
const metaStages = new Set(['account','phone_numbers','messages','pricing']);
const metaCount = v => integer(v,0,Number.MAX_SAFE_INTEGER);
const metaNullableCount = v => v===null || metaCount(v);
const metaNullableAmount = v => v===null || waAmount(v);
function metaUnavailable(v) {
  guard(v?.available===false && metaErrors.has(v.error)
    && (v.graphCode===null || metaCount(v.graphCode)), 'WA_RESPONSE', 502);
  return {available:false,error:v.error,graphCode:v.graphCode,
    stage:metaStages.has(v.stage)?v.stage:null,
    httpStatus:integer(v.httpStatus,100,599)?v.httpStatus:null};
}
function normalizeMeta(data,options) {
  guard(data.source==='meta' && data.scope==='waba'
    && metaCount(data.fromMs) && metaCount(data.toMs)
    && data.fromMs===Math.floor(options.fromMs/1000)*1000
    && data.toMs>data.fromMs && data.toMs<=options.toMs
    && options.toMs-data.toMs<=300000
    && (data.currency===null || (typeof data.currency==='string' && /^[A-Z]{3}$/.test(data.currency))),
    'WA_RESPONSE', 502);
  const connection=data.connection?.available===true
    ? {available:true} : metaUnavailable(data.connection);
  const m=data.messages, p=data.pricing;
  let messages, pricing;
  if(m?.available===true){
    guard(connection.available && metaCount(m.sent) && metaCount(m.delivered),'WA_RESPONSE',502);
    messages={available:true,sent:m.sent,delivered:m.delivered};
  }else{messages=metaUnavailable(m);}
  if(p?.available===true){
    guard(connection.available && metaCount(p.volume)
      && metaNullableAmount(p.approximateCost)
      && metaNullableCount(p.authenticationVolume)
      && metaNullableAmount(p.authenticationApproximateCost)
      && (p.authenticationVolume===null || p.authenticationVolume<=p.volume)
      && (data.currency!==null || (p.approximateCost===null && p.authenticationApproximateCost===null)),
      'WA_RESPONSE',502);
    pricing={available:true,volume:p.volume,approximateCost:p.approximateCost,
      authenticationVolume:p.authenticationVolume,
      authenticationApproximateCost:p.authenticationApproximateCost};
  }else{pricing=metaUnavailable(p);}
  return {success:true,source:'meta',scope:'waba',currency:data.currency,
    from:new Date(data.fromMs).toISOString(),to:new Date(data.toMs).toISOString(),
    connection,messages,pricing};
}
async function waReport(action, options) {
  const key = process.env.ZAD_WA_REPORT_KEY;
  guard(typeof key==='string' && /^[a-f0-9]{64}$/i.test(key)
    && key!==process.env.TEST_API_KEY, 'WA_CONFIG', 503);
  let res, data;
  try {
    res = await fetch(WA_REPORT_URL, {
      method:'POST',
      redirect:'error',
      signal:AbortSignal.timeout(action==='meta'?23000:10000),
      headers:{Authorization:'Bearer '+key,'Content-Type':'application/json'},
      body:JSON.stringify({action,...options})
    });
    if(res.ok) data=await res.json();
  } catch {
    reject(502,'WA_UNAVAILABLE');
  }
  guard(res.ok && data?.success===true, 'WA_UNAVAILABLE', 502);
  if(action==='meta') return normalizeMeta(data,options);
  if(action==='list'){
    guard(Array.isArray(data.rows) && data.rows.length<=100
      && (data.next===null || waCursor(data.next)), 'WA_RESPONSE', 502);
    return {success:true,rows:data.rows.map(waRow),next:data.next};
  }
  if(action==='period'){
    guard(Array.isArray(data.rows) && data.rows.length<=500
      && typeof data.truncated==='boolean', 'WA_RESPONSE', 502);
    return {rows:data.rows.map(waRow),truncated:data.truncated};
  }
  guard(integer(data.count,0,1000) && typeof data.truncated==='boolean'
    && data.statusCounts && typeof data.statusCounts==='object'
    && !Array.isArray(data.statusCounts), 'WA_RESPONSE', 502);
  const counts={};
  for(const [status,count] of Object.entries(data.statusCounts)){
    guard(waStatuses.includes(status) && integer(count,0,data.count), 'WA_RESPONSE', 502);
    counts[status]=count;
  }
  guard(Object.values(counts).reduce((n,v)=>n+v,0)===data.count, 'WA_RESPONSE', 502);
  return {success:true,count:data.count,truncated:data.truncated,statusCounts:counts,
    estimate:waCosts(data.estimate,data.count),billed:waCosts(data.billed,data.count)};
}

export default async function handler(req) {
  if (req.method !== 'POST') return reply(405,{success:false,error:'METHOD'});
  const {ZAD_ADMIN_JSON,ZAD_APP_IDS,ZAD_ADMIN_UIDS} = process.env;
  const ids = (ZAD_ADMIN_UIDS||'').split(',').map(v=>v.trim());
  const apps = (ZAD_APP_IDS||'').split(',').map(v=>v.trim()).filter(Boolean);
  if (!ZAD_ADMIN_JSON || !apps.length || ids.length !== 2 || !ids.every(id) || ids[0]===ids[1]) {
    return reply(503,{success:false,error:'CONFIG'});
  }
  const bearer = req.headers.get('authorization')||'';
  const proof = req.headers.get('x-firebase-appcheck');
  if (!bearer.startsWith('Bearer ') || !proof) return reply(401,{success:false,error:'AUTH'});
  try {
    const app = getApps()[0] ?? initializeApp({credential:cert(JSON.parse(ZAD_ADMIN_JSON))});
    const auth=getAuth(app);
    const checked=await getAppCheck(app).verifyToken(proof).catch(()=>null);
    if(!checked||!apps.includes(checked.appId))return reply(403,{success:false,error:'APP'});
    const token=await auth.verifyIdToken(bearer.slice(7),true).catch(()=>null);
    if(!token||token.admin!==true||!ids.includes(token.uid))return reply(403,{success:false,error:'ADMIN'});
    const user=await auth.getUser(token.uid);
    if(user.disabled||user.customClaims?.admin!==true)return reply(403,{success:false,error:'ADMIN'});
    const raw=await req.text();
    guard(raw.length<=64000);
    const b=JSON.parse(raw);
    guard(b && typeof b.action==='string');
    const db=getFirestore(app);
    const audit=(tx,action,details,before,after,targetId)=>{
      tx.create(db.collection('admin_audit_logs').doc(), {
        actorUid:token.uid, actorName:user.displayName?.split('|').pop()||token.uid,
        action,details,before,after,targetId,createdAt:time()
      });
    };
    const notice=(tx,uid,key,title,body)=>{
      guard(id(uid),'ACCOUNT');
      tx.set(db.collection('notifications').doc(uid).collection('items').doc(key), {
        title,body,read:false,createdAt:time()
      });
    };
    if(b.action==='list'){
      guard(Object.hasOwn(listCollections,b.section));
      guard(b.cursor===undefined || b.cursor===null || id(b.cursor));
      if(b.section==='whatsapp'){
        guard(b.cursor==null || waCursor(b.cursor));
        return reply(200,await waReport('list',{cursor:b.cursor??null}));
      }
      const col=db.collection(listCollections[b.section]);
      let query=b.section==='products'?col.orderBy(FieldPath.documentId()):
        col.orderBy('createdAt','desc').orderBy(FieldPath.documentId());
      if(b.cursor){
        const last=await col.doc(b.cursor).get();
        guard(last.exists,'REFRESH',409);
        query=query.startAfter(last);
      }
      const snap=await query.limit(101).get();
      const docs=snap.docs.slice(0,100);
      return reply(200,{success:true,rows:docs.map(asRow),next:snap.size>100?docs.at(-1).id:null});
    }
    if(b.action==='whatsappToday'){
      const [start,end]=period(1);
      return reply(200,await waReport('today',{fromMs:start.toMillis(),toMs:end.toMillis()}));
    }
    // WhatsApp-only summary and detail export, using the existing private D1 API.
    if(b.action==='whatsappPeriod'){
      guard(['today','week','month'].includes(b.range));
      const now=Date.now(), local=new Date(now+3*3600000);
      const offset=b.range==='week'?6:0;
      const first=b.range==='month'?1:local.getUTCDate()-offset;
      const fromMs=Date.UTC(local.getUTCFullYear(),local.getUTCMonth(),first)-3*3600000;
      const options={fromMs,toMs:now};
      const [summary,detail]=await Promise.all([
        waReport('today',options),waReport('period',options)
      ]);
      return reply(200,{
        success:true,from:new Date(fromMs).toISOString(),to:new Date(now).toISOString(),
        summary,rows:detail.rows,rowsTruncated:detail.truncated
      });
    }
    // Keep Meta analytics independent so the D1 report still works if Meta is down.
    if(b.action==='whatsappMetaPeriod'){
      guard(['today','week','month'].includes(b.range));
      const now=Date.now(), local=new Date(now+3*3600000);
      const first=b.range==='month'?1:local.getUTCDate()-(b.range==='week'?6:0);
      const fromMs=Date.UTC(local.getUTCFullYear(),local.getUTCMonth(),first)-3*3600000;
      return reply(200,await waReport('meta',{fromMs,toMs:now}));
    }
    if(b.action==='productPrivate'){
      guard(id(b.id));
      const p=await db.collection('admin_product_costs').doc(b.id).get();
      const data=p.data();
      return reply(200,{success:true,cost:data?.cost??null,supplier:data?.supplier??''});
    }
    if(b.action==='productSave'){
      guard(id(b.id)&&typeof b.version==='string'&&typeof b.active==='boolean');
      guard(string(b.name,160)&&string(b.category,100)&&string(b.image,31));
      guard(integer(b.price,1,1e9)&&integer(b.oldPrice,b.price,1e9));
      guard(b.cost===null||integer(b.cost,1,1e9));
      guard(string(b.supplier,160,false));
      const fields={name:b.name.trim(),category:b.category.trim(),image:b.image.trim(),
        price:b.price,oldPrice:b.oldPrice,active:b.active};
      for(const key of textFields){
        if(b[key]!==undefined){
          guard(string(b[key],1000,false));
          fields[key]=b[key].trim();
        }
      }
      const ref=db.collection('products').doc(b.id), secret=db.collection('admin_product_costs').doc(b.id);
      await db.runTransaction(async tx=>{
        const [p,c]=await tx.getAll(ref,secret);
        guard(version(p)===b.version,'CHANGED',409);
        const prev=p.data()||{};
        const oldCost=c.data()||{};
        tx.set(ref,{...fields,updatedAt:time(),...(!p.exists?{createdAt:time()}: {})},{merge:true});
        tx.set(secret,{cost:b.cost,supplier:b.supplier.trim(),updatedAt:time()});
        audit(tx,p.exists?'تعديل منتج':'إضافة منتج',fields.name,
          {name:prev.name??null,price:prev.price??null,active:prev.active??null,cost:oldCost.cost??null},
          {name:fields.name,price:fields.price,active:fields.active,cost:b.cost},b.id);
      });
      return reply(200,{success:true});
    }
    if(b.action==='orderStatus'){
      guard(id(b.id)&&Object.hasOwn(orderStates,b.status)&&Object.hasOwn(orderStates,b.previous));
      guard(orderStates[b.previous].includes(b.status),'TRANSITION',409);
      guard(string(b.reason,300,b.status==='cancelled'));
      const ref=db.collection('orders').doc(b.id);
      await db.runTransaction(async tx=>{
        const s=await tx.get(ref), d=s.data();
        guard(d&&d.status===b.previous,'CHANGED',409);
        guard(id(d.customerId),'ACCOUNT',409);
        tx.update(ref,{status:b.status,statusUpdatedAt:time(),
          ...(b.status==='delivered'?{deliveredAt:time()}:{}),
          ...(b.status==='cancelled'?{cancelledAt:time(),cancelReason:b.reason.trim()}: {})});
        notice(tx,d.customerId,'order_'+b.id+'_'+b.status,'تحديث الطلب',
          'طلبك '+b.id+' • '+orderLabels[b.status]+(b.status==='cancelled'?' • '+b.reason.trim():''));
        audit(tx,'تغيير حالة الطلب',b.id+(b.reason.trim()?' • '+b.reason.trim():''),d.status,b.status,b.id);
      });
      return reply(200,{success:true});
    }
    if(b.action==='supportReply'){
      guard(id(b.id)&&typeof b.version==='string'&&string(b.message,1500)&&typeof b.close==='boolean');
      const ref=db.collection('support_tickets').doc(b.id);
      await db.runTransaction(async tx=>{
        const s=await tx.get(ref),d=s.data();
        guard(d&&version(s)===b.version&&d.status!=='closed'&&id(d.customerId),'CHANGED',409);
        const key=db.collection('notifications').doc(d.customerId).collection('items').doc().id;
        const status=b.close?'closed':'answered';
        notice(tx,d.customerId,key,'رد الدعم • '+String(d.subject||'شكوى'),b.message.trim());
        tx.update(ref,{status,adminReply:b.message.trim(),repliedAt:time(),repliedBy:token.uid});
        audit(tx,'رد على شكوى',String(d.subject||b.id),d.status,status,b.id);
      });
      return reply(200,{success:true});
    }
    if(b.action==='expenseSave'){
      guard(id(b.id)&&string(b.description,200)&&string(b.category,60)&&integer(b.amountMinor,1,1e12));
      guard(['YER','USD','SAR'].includes(b.currency));
      const ref=db.collection('admin_expenses').doc(b.id);
      await db.runTransaction(async tx=>{
        const s=await tx.get(ref);
        guard(!s.exists,'EXISTS',409);
        const d={description:b.description.trim(),category:b.category.trim(),amount:b.amountMinor/(b.currency==='YER'?1:100),amountMinor:b.amountMinor,
          currency:b.currency,voided:false,createdAt:time(),actorUid:token.uid};
        tx.create(ref,d);
        audit(tx,'تسجيل مصروف',d.description,null,{amount:d.amount,currency:d.currency},b.id);
      });
      return reply(200,{success:true});
    }
    if(b.action==='expenseVoid'){
      guard(id(b.id)&&string(b.reason,200));
      const ref=db.collection('admin_expenses').doc(b.id);
      await db.runTransaction(async tx=>{
        const d=(await tx.get(ref)).data();
        guard(d&&!d.voided,'CHANGED',409);
        tx.update(ref,{voided:true,voidReason:b.reason.trim(),voidedAt:time()});
        audit(tx,'إلغاء قيد مصروف',d.description+' • '+b.reason.trim(),false,true,b.id);
      });
      return reply(200,{success:true});
    }
    if(b.action==='campaignCreate'){
      guard(id(b.id)&&string(b.title,100)&&string(b.body,1500)&&['all','customer','trader','single'].includes(b.audience));
      guard(b.audience!=='single'||(id(b.target)&&!ids.includes(b.target)));
      const ref=db.collection('admin_campaigns').doc(b.id);
      await db.runTransaction(async tx=>{
        const old=await tx.get(ref);
        guard(!old.exists,'EXISTS',409);
        if(b.audience==='single'){
          const profile=(await tx.get(db.collection('users').doc(b.target))).data();
          guard(profile?.status==='active'&&['customer','trader'].includes(profile.role),'ACCOUNT',409);
        }
        tx.create(ref,{title:b.title.trim(),body:b.body.trim(),audience:b.audience,
          target:b.audience==='single'?b.target:null,cursor:null,sent:0,scanned:0,done:false,
          createdAt:time(),actorUid:token.uid});
        audit(tx,'إنشاء حملة إشعارات',b.title.trim(),null,b.audience,b.id);
      });
      return reply(200,{success:true});
    }
    if(b.action==='campaignNext'){
      guard(id(b.id));
      const ref=db.collection('admin_campaigns').doc(b.id);
      const result=await db.runTransaction(async tx=>{
        const d=(await tx.get(ref)).data();
        guard(d,'NOT_FOUND',404);
        if(d.done)return {done:true,sent:d.sent};
        let docs;
        if(d.audience==='single'){
          docs=[await tx.get(db.collection('users').doc(d.target))];
        } else {
          let q=db.collection('users').orderBy(FieldPath.documentId()).limit(100);
          if(d.cursor)q=q.startAfter(d.cursor);
          docs=(await tx.get(q)).docs;
        }
        const eligible=docs.filter(s=>s.exists&&!ids.includes(s.id)&&s.data()?.status==='active'&&
          ['customer','trader'].includes(s.data()?.role)&&
          (['all','single'].includes(d.audience)||s.data()?.role===d.audience));
        for(const s of eligible)notice(tx,s.id,'campaign_'+b.id,d.title,d.body);
        const done=d.audience==='single'||docs.length<100, sent=d.sent+eligible.length;
        tx.update(ref,{sent,scanned:d.scanned+docs.length,cursor:docs.at(-1)?.id||d.cursor,done,updatedAt:time()});
        if(done)audit(tx,'اكتمال حملة إشعارات',d.title,d.sent,sent,b.id);
        return {done,sent};
      });
      return reply(200,{success:true,...result});
    }
    if(b.action==='report'){
      guard(integer(b.days,1,31));
      const [start,end]=period(b.days);
      const names={orders:'orders',registrations:'users',expenses:'admin_expenses',
        support:'support_tickets',logs:'admin_audit_logs',whatsapp:'admin_whatsapp_events',
        health:'admin_health_events'};
      const sections=await Promise.all(Object.entries(names).map(async ([key,col])=>{
        if(key==='whatsapp'){
          return [key,await waReport('period',{fromMs:start.toMillis(),toMs:end.toMillis()})];
        }
        const q=await db.collection(col).where('createdAt','>=',start).where('createdAt','<=',end)
          .orderBy('createdAt','desc').limit(501).get();
        let rows=q.docs.slice(0,500).map(asRow);
        if(key==='registrations')rows=rows.filter(r=>!ids.includes(r.id));
        const keys={
          orders:['id','customerName','phone','status','total','createdAt','deliveredAt'],
          registrations:['id','name','phone','role','status','createdAt'],
          expenses:['id','description','category','currency','amount','amountMinor','voided','createdAt'],
          support:['id','subject','status','createdAt'],
          logs:['id','actorName','action','details','createdAt'],
          whatsapp:['id','phone','purpose','status','estimatedCostUsd','billedCostUsd','createdAt'],
          health:['id','kind','screen','severity','durationMs','createdAt']
        };
        rows=rows.map(r=>Object.fromEntries(keys[key].map(k=>[k,r[k]??null])));
        // Reports have a fixed row limit; the app must disclose incomplete data.
        return [key,{rows,truncated:q.size>500}];
      }));
      return reply(200,{success:true,from:start.toDate().toISOString(),to:end.toDate().toISOString(),
        sections:Object.fromEntries(sections)});
    }
    return reply(400,{success:false,error:'ACTION'});
  } catch(err){
    if(err instanceof SyntaxError)return reply(400,{success:false,error:'JSON'});
    if(err.status)return reply(err.status,{success:false,error:err.error});
    console.error('ZAD_ADMIN_CONSOLE',err?.code||'SERVICE');
    return reply(503,{success:false,error:'SERVICE'});
  }
}
