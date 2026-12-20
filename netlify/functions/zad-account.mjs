import { cert, getApps, initializeApp } from "firebase-admin/app";
import { getAuth } from "firebase-admin/auth";
import { getAppCheck } from "firebase-admin/app-check";
import { FieldValue, getFirestore } from "firebase-admin/firestore";
import { createHash } from "node:crypto";

const reply = (status, data) => Response.json(data, {
  status, headers: { "Cache-Control": "no-store" }
});
const fail = (status, error) => reply(status, {success:false, error});

async function allow(db, ip, action) {
  if (!ip) return false;
  const id = createHash("sha256").update(action + ":" + ip).digest("hex");
  const ref = db.collection("_zadLimits").doc(id);
  return db.runTransaction(async tx => {
    const old = (await tx.get(ref)).data();
    const now = Date.now();
    const recent = (old?.times || []).filter(t => t > now - 600000);
    if (recent.length >= (action === "send" ? 6 : 30)) return false;
    tx.set(ref, {times:[...recent,now], expiresAt:new Date(now + 86400000)});
    return true;
  });
}

export default async function handler(req, ctx) {
  if (req.method !== "POST") return fail(405,"METHOD");
  if (!req.headers.get("content-type")?.startsWith("application/json"))
    return fail(415,"JSON");
  const {ZAD_ADMIN_JSON, ZAD_APP_IDS, TEST_API_KEY} = process.env;
  if (!ZAD_ADMIN_JSON || !ZAD_APP_IDS || !TEST_API_KEY) return fail(503,"CONFIG");
  try {
    const app = getApps()[0] ?? initializeApp({credential:cert(JSON.parse(ZAD_ADMIN_JSON))});
    const token = req.headers.get("x-firebase-appcheck");
    if (!token) return fail(403,"APP");
    const proof = await getAppCheck(app).verifyToken(token).catch(() => null);
    if (!proof || !ZAD_APP_IDS.split(",").map(x => x.trim()).includes(proof.appId))
      return fail(403,"APP");
    const raw = await req.text();
    if (raw.length > 4096) return fail(413,"SIZE");
    let body;
    try { body = JSON.parse(raw); } catch { return fail(400,"JSON"); }
    const {action,phone,otp,name,business,password,trader} = body ?? {};
    const send = action === "send";
    if ((!send && action !== "register") || typeof phone !== "string" ||
        !/^9677[0-9]{8}$/.test(phone)) return fail(400,"PHONE");
    if (!send && (typeof otp !== "string" || !/^[0-9]{6}$/.test(otp) ||
        typeof name !== "string" || name.length > 100 || name.trim().split(/\s+/).length < 4 ||
        typeof business !== "string" || !business.trim() || business.length > 150 ||
        typeof password !== "string" || password.length < 6 || password.length > 128 ||
        typeof trader !== "boolean")) return fail(400,"PROFILE");
    const db = getFirestore(app);
    if (!await allow(db, ctx.ip, action)) return fail(429,"NETWORK_LIMIT");
    const auth = getAuth(app);
    const phoneNumber = "+" + phone;
    const email = "p" + phone + "@phone.zad.invalid";
    if (send) {
      const existing = await auth.getUserByPhoneNumber(phoneNumber).catch(e => {
        if (e.code === "auth/user-not-found") return null;
        throw e;
      });
      if (existing) return fail(409,"EXISTS");
    }
    const upstream = await fetch("https://zad-otp.nasrsaqqaf.workers.dev/" +
      (send ? "send-otp" : "verify-otp"), {
        method:"POST", redirect:"error", signal:AbortSignal.timeout(12000),
        headers:{"Content-Type":"application/json",Authorization:"Bearer " + TEST_API_KEY},
        body:JSON.stringify(send ? {phone} : {phone,otp})
      });
    const data = await upstream.json();
    if (upstream.status === 429) return fail(429,"RATE");
    if (!send && upstream.status === 400) return fail(400,"INVALID_CODE");
    if (upstream.status !== 200 || data.success !== true) return fail(502,"WORKER");
    if (send) return reply(200,{success:true});
    if (data.verified !== true) return fail(502,"WORKER");

    // TT requests review only. Never grant admin or merchant permissions on self-signup.
    const user = await auth.createUser({
      phoneNumber, email, password, disabled:true, displayName:"عميل|" + name.trim()
    });
    const profile = db.collection("users").doc(user.uid);
    let created = false;
    try {
      await auth.setCustomUserClaims(user.uid, {zadPhone:true, zadRole:"customer"});
      await profile.create({name:name.trim(), businessName:business.trim(), phone, email,
        role:"customer", status:"active", traderRequested:trader, phoneVerified:true,
        createdAt:FieldValue.serverTimestamp()});
      created = true;
      await auth.updateUser(user.uid,{disabled:false});
    } catch {
      if (created) await profile.delete().catch(() => {});
      await auth.deleteUser(user.uid).catch(() => {});
      return fail(503,"PROFILE");
    }
    return reply(200,{success:true,verified:true,created:true});
  } catch(e) {
    if (["auth/email-already-exists","auth/phone-number-already-exists"].includes(e.code))
      return fail(409,"EXISTS");
    return fail(503,"SERVICE");
  }
}
