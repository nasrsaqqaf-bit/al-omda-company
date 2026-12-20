export default async function (request) {
  const reply = (status, result) => Response.json(
    { result },
    { status, headers: { "Cache-Control": "no-store" } }
  );

  if (request.method !== "GET") return reply(405, "GET_ONLY");

  try {
    const res = await fetch("https://zad-otp.nasrsaqqaf.workers.dev/", {
      signal: AbortSignal.timeout(8000),
      redirect: "error"
    });

    if (!res.ok) return reply(502, "WORKER_HTTP_" + res.status);

    const data = await res.json().catch(() => null);

    if (data?.service !== "ZAD OTP" || data.server !== "OK" ||
        data.database !== true) {
      return reply(502, "UNEXPECTED_RESPONSE");
    }

    return reply(200, "ZAD_OK");
  } catch (err) {
    return err.name === "TimeoutError"
      ? reply(504, "TIMEOUT")
      : reply(502, "CONNECTION_FAILED");
  }
}
