// AISIX Custom Script Guardrail -> Patronus guardrail (ark-api's POST /v1/scan/sync, which the
// harness's Python service for enterprise configurations answers the same way). One multipart
// `text` field per segment; the request is blocked if any segment's injection decision is
// "detected".
export async function checkInput(ctx) {
  const boundary = "patronus" + Date.now().toString(16) + Math.random().toString(16).slice(2);
  let body = "";
  for (const segment of ctx.segments) {
    body += "--" + boundary + "\r\nContent-Disposition: form-data; name=\"text\"\r\n\r\n" + segment + "\r\n";
  }
  body += "--" + boundary + "--\r\n";
  const resp = await fetch(ctx.secrets.PATRONUS_GUARDRAIL_URL + "/v1/scan/sync", {
    method: "POST",
    headers: {
      "content-type": "multipart/form-data; boundary=" + boundary,
      "authorization": "Bearer " + ctx.secrets.PATRONUS_GUARDRAIL_TOKEN,
    },
    body,
  });
  // Any non-200 throws: AISIX then applies fail_open (false = block).
  if (!resp.ok) throw new Error("patronus guardrail returned " + resp.status);
  const answer = await resp.json();
  for (const job of answer.jobs) {
    for (const decision of job.decision) {
      if (decision.module === "injection" && decision.outcome === "detected") {
        return { action: "block", reason_code: "patronus_injection", reason: decision.decided_by };
      }
    }
  }
  return { action: "allow" };
}
