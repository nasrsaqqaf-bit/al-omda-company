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
      const q=await db.collection('admin_whatsapp_events').where('createdAt','>=',start)
        .where('createdAt','<=',end).orderBy('createdAt','desc').limit(1001).get();
      const rows=q.docs.slice(0,1000).map(d=>d.data());
      const statusCounts={};
      for(const r of rows){
        const k=['accepted','sent','delivered','read','failed'].includes(r.status)?r.status:'unknown';
        statusCounts[k]=(statusCounts[k]||0)+1;
      }
      const cost=key=>{
        const known=rows.filter(r=>typeof r[key]==='number'&&Number.isFinite(r[key])&&r[key]>=0);
        return {known:known.length,total:known.reduce((n,r)=>n+r[key],0)};
      };
      return reply(200,{success:true,count:rows.length,truncated:q.size>1000,statusCounts,
        estimate:cost('estimatedCostUsd'),billed:cost('billedCostUsd')});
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
