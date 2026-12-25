import { cert, getApps, initializeApp } from "firebase-admin/app";
import { getAuth } from "firebase-admin/auth";
import { getAppCheck } from "firebase-admin/app-check";
import { FieldValue, getFirestore } from "firebase-admin/firestore";
import { createHash } from "node:crypto";

const reply = (status, data) => Response.json(data, {
  status, headers: { "Cache-Control": "no-store" }
});

const fail = (status, error) =>
  reply(status, {success:false, error});

async function allow(db, ip, action) {
  if (!ip) return false;

  const id = createHash("sha256")
    .update("order:" + action + ":" + ip)
    .digest("hex");

  const ref = db.collection("_zadLimits").doc(id);

  return db.runTransaction(async tx => {
    const old = (await tx.get(ref)).data();
    const now = Date.now();

    const recent = (old?.times || [])
      .filter(t => t > now - 600000);

    if (recent.length >= (action === "send" ? 6 : 30))
      return false;

    tx.set(ref, {
      times:[...recent,now],
      expiresAt:new Date(now + 86400000)
    });

    return true;
  });
}

export default async function handler(req, ctx) {

  if(req.method==="GET" &&
    new URL(req.url).searchParams.get("view")==="support"){

    const info={};

    for(const key of [
      "phone","wa","start","end","fb","ig","yt"
    ]){

      const v=(
        process.env["ZAD_"+key.toUpperCase()]||""
      ).trim();

      if(["phone","wa"].includes(key)){
        if(/^\+?[1-9]\d{6,14}$/.test(v))
          info[key]=v.replace("+","");

      }else if(["start","end"].includes(key)){
        if(/^([01]\d|2[0-3]):[0-5]\d$/.test(v))
          info[key]=v;

      }else{
        try{
          const u=new URL(v);

          const host={
            fb:"facebook.com",
            ig:"instagram.com",
            yt:"youtube.com"
          }[key];

          if(
            u.protocol==="https:" &&
            !u.username &&
            !u.password &&
            !u.port &&
            [host,"www."+host].includes(u.hostname) &&
            u.pathname.length>1
          )info[key]=u.href;

        }catch{}
      }
    }

    return reply(200,info);
  }

  if (req.method !== "POST")
    return fail(405,"METHOD");

  if (!req.headers.get("content-type")
    ?.startsWith("application/json"))
    return fail(415,"JSON");

  const {ZAD_ADMIN_JSON, ZAD_APP_IDS} = process.env;

  if (!ZAD_ADMIN_JSON || !ZAD_APP_IDS)
    return fail(503,"CONFIG");

  let stage="INIT", pending;

  try {

    const app = getApps()[0] ??
      initializeApp({
        credential:cert(JSON.parse(ZAD_ADMIN_JSON))
      });

    stage="APP";

    const token = req.headers.get("x-firebase-appcheck");

    if (!token) return fail(403,"APP");

    const proof = await getAppCheck(app)
      .verifyToken(token)
      .catch(() => null);

    if (!proof ||
      !ZAD_APP_IDS.split(",")
        .map(x => x.trim())
        .includes(proof.appId))
      return fail(403,"APP");

    stage="AUTH";

    const bearer = req.headers.get("authorization") || "";

    if (!bearer.startsWith("Bearer "))
      return fail(401,"AUTH");

    const user = await getAuth(app)
      .verifyIdToken(bearer.slice(7),true)
      .catch(()=>null);

    if (!user || user.admin ||
      !(user.zadPhone === true &&
        user.zadRole === "customer" ||
        user.email_verified === true &&
        !user.zadPhone))
      return fail(403,"ACCOUNT");

    const uid=user.uid;
    const db=getFirestore(app);

    stage="BODY";

    const raw=await req.text();

    if(raw.length>64000)
      return fail(400,"INPUT");

    let body;

    try {
      body=JSON.parse(raw);
    } catch {
      return fail(400,"INPUT");
    }

    const {
      addressId,address,items,requestId
    }=body??{};

    const validId=x=>
      typeof x==="string" &&
      x.length>0 &&
      x.length<=300 &&
      !x.includes("/") &&
      ![".",".."].includes(x);

    const personal=body?.action==="saveDelivery";

    stage="LIMIT";

    if (!await allow(
      db,ctx.ip,personal?"delivery":"order"
    )) return fail(429,"LIMIT");

    if(personal){

      const {deliveryPhone,newPoint}=body;

      if(
        typeof deliveryPhone!=="string" ||
        !/^7[0-9]{8}$/.test(deliveryPhone) ||
        typeof newPoint!=="boolean" ||
        typeof address!=="string" ||
        address.length>1000 ||
        !(validId(addressId)&&address.trim() ||
          addressId===""&&address==="")
      )return fail(400,"INPUT");

      if(newPoint){

        const coords=/^https:\/\/www\.google\.com\/maps\/search\/\?api=1&query=(-?\d+(?:\.\d+)?),(-?\d+(?:\.\d+)?)$/.exec(address);

        if(
          !coords ||
          Math.abs(+coords[1])>90 ||
          Math.abs(+coords[2])>180 ||
          !/^[A-Za-z0-9]{20}$/.test(addressId)
        )return fail(400,"INPUT");
      }

      stage="DELIVERY";

      const owner=db.collection("users").doc(uid);

      const place=addressId
        ?db.collection("addresses")
          .doc(uid)
          .collection("items")
          .doc(addressId)
        :null;

      const reject=reason=>{
        throw Object.assign(new Error(),{reason});
      };

      await db.runTransaction(async tx=>{

        const profile=(await tx.get(owner)).data();

        if(
          profile?.status!=="active" ||
          profile.role!=="customer" ||
          (user.zadPhone&&(
            !profile.phoneVerified ||
            user.phone_number!=="+"+profile.phone
          ))
        )reject("ACCOUNT");

        if(place){

          const old=(await tx.get(place)).data();

          if(!old&&newPoint){

            tx.create(place,{
              label:"موقع على الخريطة",
              address,
              updatedAt:FieldValue.serverTimestamp()
            });

          }else if(old?.address!==address){
            reject("ADDRESS");
          }
        }

        tx.update(owner,{
          deliveryPhone,
          deliveryAddressId:addressId
        });
      });

      return reply(200,{saved:true});
    }

    function discount(code,amount){

      if(code==="")return 0;

      if(typeof code!=="string" ||
        !/^[A-Z0-9_-]{3,32}$/.test(code))
        return -1;

      let rules;

      try{
        rules=JSON.parse(
          process.env.ZAD_COUPONS_JSON||"{}"
        );
      }catch{
        return -1;
      }

      const pct=rules?.[code];

      if(!Number.isInteger(pct) ||
        pct<1 || pct>100)
        return -1;

      return Math.floor(amount*pct/100)||-1;
    }

    if(body?.action==="quoteCoupon"){

      if(
        !Number.isSafeInteger(body.subtotal) ||
        body.subtotal<1 ||
        body.subtotal>1e15 ||
        !body.code
      )return fail(400,"INPUT");

      const amount=discount(
        body.code,body.subtotal
      );

      return amount<0
        ?fail(400,"COUPON")
        :reply(200,{discount:amount});
    }

    const modern=body?.action==="submitV11";

    if(body?.action!==undefined&&!modern)
      return fail(400,"INPUT");

    const details=modern?body.checkout:null;

    if(modern&&(
      !details ||
      typeof details.deliveryPhone!=="string" ||
      !/^7[0-9]{8}$/.test(details.deliveryPhone) ||
      typeof details.note!=="string" ||
      details.note.length>500 ||
      details.payment!=="cash_on_delivery" ||
      typeof details.code!=="string" ||
      !Number.isSafeInteger(details.discount) ||
      details.discount<0 ||
      (details.time!==null &&
        !Number.isSafeInteger(details.time))
    ))return fail(400,"INPUT");

    if(
      !validId(addressId) ||
      typeof address!=="string" ||
      !address.trim() ||
      address.length>1000 ||
      typeof requestId!=="string" ||
      !/^[0-9a-f]{32}$/.test(requestId) ||
      !Array.isArray(items) ||
      !items.length ||
      items.length>100 ||
      items.some(i=>
        !validId(i?.productId) ||
        !Number.isInteger(i.quantity) ||
        i.quantity<1 ||
        i.quantity>10000
      ) ||
      new Set(items.map(i=>i.productId)).size
        !==items.length
    )return fail(400,"INPUT");

    const hash=x=>createHash("sha256")
      .update(JSON.stringify(x))
      .digest("hex");

    const orderId=hash([uid,requestId]).slice(0,32);

    const order=db.collection("orders").doc(orderId);

    const fingerprint=hash(
      modern
        ?[addressId,address,items,details]
        :[addressId,address,items]
    );

    const reject=code=>{
      throw Object.assign(new Error(),{reason:code});
    };

    if(body.checkOnly===true){

      const saved=(await order.get()).data();

      if(saved?.customerId===uid &&
        saved.fingerprint===fingerprint)
        return reply(200,{success:true,orderId});

      return fail(409,"UNKNOWN");
    }

    pending={order,orderId,uid,fingerprint};

    await db.runTransaction(async tx=>{

      stage="LOOKUP";

      const existing=(await tx.get(order)).data();

      if(existing){

        if(existing.customerId!==uid ||
          existing.fingerprint!==fingerprint)
          reject("CHANGED");

        return;
      }

      stage="PROFILE";

      const profile=(
        await tx.get(db.collection("users").doc(uid))
      ).data();

      if(profile?.status!=="active" ||
        profile.role!=="customer")
        reject("ACCOUNT");

      if(user.zadPhone&&(
        !profile.phoneVerified ||
        user.phone_number!=="+"+profile.phone
      ))reject("ACCOUNT");

      stage="ADDRESS";

      const place=(
        await tx.get(
          db.collection("addresses")
            .doc(uid)
            .collection("items")
            .doc(addressId)
        )
      ).data();

      if(place?.address!==address)
        reject("ADDRESS");

      stage="CART";

      const cart=await tx.get(
        db.collection("carts")
          .doc(uid)
          .collection("items")
          .limit(101)
      );

      const quantities=new Map(
        cart.docs.map(d=>[d.id,d.data().quantity])
      );

      if(cart.size!==items.length ||
        items.some(i=>
          quantities.get(i.productId)!==i.quantity
        ))reject("CHANGED");

      stage="CATALOG";

      const docs=await tx.getAll(
        ...items.map(i=>
          db.collection("products").doc(i.productId)
        )
      );

      const catalog=new Map(
        docs.map(d=>[d.id,d.data()])
      );

      let total=0;
      let beforeDiscount=0;

      const lines=items.map(i=>{

        const {productId,quantity}=i;
        const p=catalog.get(productId);

        if(
          p?.active!==true ||
          typeof p.name!=="string" ||
          typeof p.category!=="string" ||
          !Number.isInteger(p.price) ||
          p.price<1 ||
          p.price>1e9
        )reject("CHANGED");

        const price=p.price;

        const oldPrice=
          Number.isInteger(p.oldPrice) &&
          p.oldPrice>=price
            ?p.oldPrice:price;

        if(
          oldPrice>1e9 ||
          price!==i.expectedPrice ||
          oldPrice!==i.expectedOldPrice
        )reject("CHANGED");

        const lineTotal=quantity*price;
        const lineBeforeDiscount=quantity*oldPrice;

        total+=lineTotal;
        beforeDiscount+=lineBeforeDiscount;

        return {
          productId,
          quantity,
          price,
          oldPrice,
          lineTotal,
          lineBeforeDiscount,
          lineSavings:lineBeforeDiscount-lineTotal,
          name:p.name,
          category:p.category,
          image:typeof p.image==="string" &&
            p.image.length<32?p.image:"📦"
        };
      });

      const couponDiscount=modern
        ?discount(details.code,total):0;

      if(modern&&(
        couponDiscount<0 ||
        couponDiscount!==details.discount
      ))reject("COUPON");

      if(modern&&details.time!==null&&(
        details.time<=Date.now() ||
        details.time>Date.now()+31*86400000
      ))reject("TIME");

      total-=couponDiscount;

      stage="COMMIT";

      tx.create(order,{
        customerId:uid,
        customerName:profile.name??"",
        phone:profile.phone??"",
        couponDiscount,
        couponCode:details?.code??"",
        orderNotes:details?.note??"",
        requestedAt:details?.time==null
          ?null:new Date(details.time),
        deliveryPhone:details?.deliveryPhone
          ??profile.deliveryPhone
          ??String(profile.phone??"")
            .replace(/^\+?967/,""),
        addressId,
        address,
        fingerprint,
        items:lines,
        total,
        beforeDiscount,
        savings:beforeDiscount-total,
        currency:"YER",
        deliveryFee:0,
        paymentMethod:"cash_on_delivery",
        status:"pending",
        testOnly:false,
        createdAt:FieldValue.serverTimestamp()
      });

      for(const d of cart.docs)
        tx.delete(d.ref);
    });

    return reply(200,{success:true,orderId});

  } catch(e) {

    if([
      "ADDRESS",
      "CHANGED",
      "ACCOUNT",
      "TIME",
      "COUPON"
    ].includes(e?.reason))
      return fail(409,e.reason);

    if(pending&&stage==="COMMIT"){

      try{

        const saved=(await pending.order.get()).data();

        if(saved &&
          saved.customerId===pending.uid &&
          saved.fingerprint===pending.fingerprint)
          return reply(200,{
            success:true,
            orderId:pending.orderId
          });

      }catch{}
    }

    const code=Number.isInteger(e?.code)?e.code:0;

    console.error("ZAD_ORDER",stage,code);

    return reply(503,{
      success:false,
      error:"SERVICE",
      stage:stage+"_"+code
    });
  }
}
