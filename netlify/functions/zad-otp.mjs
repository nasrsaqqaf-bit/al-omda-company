export default async function (req) {
  const reply = (status, data) => Response.json(data, {
    status, headers: { "Cache-Control": "no-store" }
  });

  const fail = (status, error) =>
    reply(status, { success: false, error });

  if (req.method !== "POST")
    return fail(405, "POST_ONLY");

  const key = process.env.TEST_API_KEY;
  const test = process.env.ZAD_TEST_ACCESS;

  if (!key || !test || test === key)
    return fail(503, "CHECK_KEYS");

  if (req.headers.get("authorization") !== "Bearer " + test)
    return fail(401, "UNAUTHORIZED");

  const body = await req.json().catch(() => null);
  const action = body?.action;

  if (!["check", "send", "verify"].includes(action))
    return fail(400, "BAD_ACTION");

  const payload = {
    phone: action === "check" ? "000" : body.phone
  };

  if (action !== "check" &&
      !/^(?:967)?7[0-9]{8}$/.test(String(payload.phone)))
    return fail(400, "BAD_PHONE");

  if (action === "verify") {
    if (!/^[0-9]{6}$/.test(String(body.otp)))
      return fail(400, "BAD_OTP");

    payload.otp = String(body.otp);
  }

  const path = action === "verify"
    ? "verify-otp"
    : "send-otp";

  try {
    const res = await fetch(
      "https://zad-otp.nasrsaqqaf.workers.dev/" + path,
      {
        method: "POST",
        headers: {
          Authorization: "Bearer " + key,
          "Content-Type": "application/json"
        },
        body: JSON.stringify(payload),
        redirect: "error",
        signal: AbortSignal.timeout(10000)
      }
    );

    const data = await res.json();

    if (res.status === 401)
      return fail(502, "WORKER_AUTH_FAILED");

    if (action === "check") {
      if (res.status === 400 &&
          data.message === "رقم الهاتف غير صحيح")
        return reply(200, {
          success: true,
          result: "ZAD_AUTH_OK"
        });

      return fail(502, "CHECK_FAILED");
    }

    return reply(res.status, data);

  } catch {
    return fail(502, "WORKER_UNREACHABLE");
  }
}
