import {
  cert,
  getApps,
  initializeApp
} from "firebase-admin/app";

import { getAuth } from "firebase-admin/auth";
import { getAppCheck } from "firebase-admin/app-check";
import { getFirestore } from "firebase-admin/firestore";
import { createHash, randomUUID } from "node:crypto";

const reply = (status, data) =>
  Response.json(data, {
    status,
    headers: {
      "Cache-Control": "no-store"
    }
  });

const fail = (status, error) =>
  reply(status, {
    success: false,
    error
  });

async function allow(db, ip, action) {
  if (!ip) return false;

  const id = createHash("sha256")
    .update("reset:" + action + ":" + ip)
    .digest("hex");

  const ref = db.collection("_zadLimits").doc(id);

  return db.runTransaction(async tx => {
    const old = (await tx.get(ref)).data();
    const now = Date.now();

    const recent = (old?.times || [])
      .filter(t => t > now - 600000);

    if (recent.length >= (action === "send" ? 6 : 30)) {
      return false;
    }

    tx.set(ref, {
      times: [...recent, now],
      expiresAt: new Date(now + 86400000)
    });

    return true;
  });
}

export default async function handler(req, ctx) {

  if (req.method !== "POST") {
    return fail(405, "METHOD");
  }

  if (!req.headers.get("content-type")
      ?.startsWith("application/json")) {
    return fail(415, "JSON");
  }

  const {
    ZAD_ADMIN_JSON,
    ZAD_APP_IDS,
    TEST_API_KEY
  } = process.env;

  if (!ZAD_ADMIN_JSON || !ZAD_APP_IDS || !TEST_API_KEY) {
    return fail(503, "CONFIG");
  }

  try {
    const app = getApps()[0] ??
      initializeApp({
        credential: cert(JSON.parse(ZAD_ADMIN_JSON))
      });

    const token = req.headers.get(
      "x-firebase-appcheck"
    );

    if (!token) {
      return fail(403, "APP");
    }

    const proof = await getAppCheck(app)
      .verifyToken(token)
      .catch(() => null);

    if (
      !proof ||
      !ZAD_APP_IDS.split(",")
        .map(x => x.trim())
        .includes(proof.appId)
    ) {
      return fail(403, "APP");
    }

    const raw = await req.text();

    if (raw.length > 4096) {
      return fail(413, "SIZE");
    }

    let body;

    try {
      body = JSON.parse(raw);
    } catch {
      return fail(400, "JSON");
    }

    const {
      action,
      phone,
      otp,
      password,
      challenge
    } = body ?? {};

    const send = action === "send";

    if (
      (!send && action !== "reset") ||
      typeof phone !== "string" ||
      !/^9677[0-9]{8}$/.test(phone)
    ) {
      return fail(400, "INPUT");
    }

    if (
      !send &&
      (
        typeof challenge !== "string" ||
        !/^[0-9a-f-]{36}$/.test(challenge) ||
        typeof otp !== "string" ||
        !/^[0-9]{6}$/.test(otp) ||
        typeof password !== "string" ||
        password.length < 8 ||
        password.length > 128
      )
    ) {
      return fail(400, "INPUT");
    }

    const db = getFirestore(app);

    if (!await allow(db, ctx.ip, action)) {
      return fail(429, "NETWORK_LIMIT");
    }

    const auth = getAuth(app);

    const id = send ? randomUUID() : challenge;

    const ref = db.collection("_zadReset").doc(id);

    const invalid = () =>
      fail(400, "INVALID_CODE");

    const sent = () =>
      reply(200, {
        success: true,
        challenge: id
      });

    const start = Date.now();

    const matches = u =>
      u &&
      !u.disabled &&
      u.phoneNumber === "+" + phone &&
      u.email === "p" + phone + "@phone.zad.invalid" &&
      u.customClaims?.zadPhone === true &&
      !u.customClaims?.admin;

    const eligible = async u => {
      if (!matches(u)) return false;

      const profile = (
        await db.collection("users")
          .doc(u.uid)
          .get()
      ).data();

      return (
        profile?.status === "active" &&
        profile.phone === phone &&
        profile.phoneVerified === true &&
        ["customer", "trader"].includes(profile.role)
      );
    };

    let user;

    if (send) {
      user = await auth
        .getUserByPhoneNumber("+" + phone)
        .catch(e => {
          if (e.code === "auth/user-not-found") {
            return null;
          }
          throw e;
        });

      if (!await eligible(user)) {
        return sent();
      }

    } else {
      const record = (await ref.get()).data();

      if (
        !record ||
        record.expiresAt.toMillis() <= start
      ) {
        return invalid();
      }

      user = await auth.getUser(record.uid);

      if (!await eligible(user)) {
        return invalid();
      }
    }

    const upstream = await fetch(
      "https://zad-otp.nasrsaqqaf.workers.dev/" +
      (send ? "send-otp" : "verify-otp"),
      {
        method: "POST",
        redirect: "error",
        signal: AbortSignal.timeout(12000),

        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer " + TEST_API_KEY
        },

        body: JSON.stringify(
          send ? { phone } : { phone, otp }
        )
      }
    );

    const data = await upstream.json();

    if (upstream.status === 429) {
      return fail(429, "RATE");
    }

    if (!send && upstream.status === 400) {
      return invalid();
    }

    if (
      upstream.status !== 200 ||
      data.success !== true
    ) {
      return fail(502, "WORKER");
    }

    if (send) {
      await ref.create({
        uid: user.uid,
        expiresAt: new Date(start + 300000)
      });

      return sent();
    }

    if (data.verified !== true) {
      return invalid();
    }

    const claimed = await db.runTransaction(
      async tx => {
        const record = (await tx.get(ref)).data();

        if (
          !record ||
          record.uid !== user.uid ||
          record.expiresAt.toMillis() <= Date.now()
        ) {
          return false;
        }

        tx.delete(ref);

        return true;
      }
    );

    if (
      !claimed ||
      !await eligible(await auth.getUser(user.uid))
    ) {
      return invalid();
    }

    await auth.updateUser(user.uid, {
      password
    });

    return reply(200, {
      success: true,
      reset: true
    });

  } catch {
    return fail(503, "SERVICE");
  }
}
