// The page the setup link opens: `/start#<setup code>`. The code rides after `#`, so it never reaches this server's
// or a proxy's access log; the page's script reads it and checks it here (POST /start/check), then offers
// Open in Tessh, a QR for a phone and the code to type. The Tessh app then makes the owner's account with it.
import { HttpError, clientIP, error, json, readJSON } from "../http.ts";
import type { Env } from "../index.ts";
import { setupLive } from "../index.ts";
import { checkWrite } from "../owner.ts";
import { qrSVG } from "../qr.ts";
import { checkSetupCode } from "../setup-code.ts";
import { originFor } from "../settings.ts";
import { icons } from "./icons.ts";
import { MARK, esc, page } from "./shell.ts";

const CSP =
  "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; " +
  "form-action 'none'; frame-ancestors 'none'; base-uri 'none'";
const HEADERS: Record<string, string> = {
  "content-type": "text/html; charset=utf-8",
  "content-security-policy": CSP,
  "x-frame-options": "DENY",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "cache-control": "no-store",
};

const LOGS_COMMAND = "docker compose logs tessh-server";
const DOWNLOAD = "https://tessh.dev/download";

/** The code as the app shows it: `HK7P-M4TR`. */
const display = (code: string) => {
  const c = code.toUpperCase().replace(/[-\s]/g, "");
  return c.length === 8 ? `${c.slice(0, 4)}-${c.slice(4)}` : c;
};

/** Where to find the link again: the logs command with a copy button. */
function findIt(restart: boolean): string {
  const command = restart ? "docker compose restart tessh-server" : LOGS_COMMAND;
  return `<div class="where-box start-help"><p>${restart ? "Restart the server for a new link:" : "Run this on the machine running Tessh Server and open the link it shows:"}</p>
<div class="cmd"><code>${command}</code><button type="button" class="btn ghost sm" data-copy="${command}">${icons.copy}<span>Copy</span></button></div>
${restart ? `<p>Then run <code>${LOGS_COMMAND}</code> and open the setup link.</p>` : ""}</div>`;
}

function render(req: Request, env: Env): string {
  const host = new URL(originFor(req, env)).host;
  const reset = env.SETUP?.scope === "owner";
  let body: string;
  if (!env.SETUP && env.SETTINGS.setupDone) {
    body = `<section class="ocard">${MARK}<h3>This server is set up</h3>
<p class="sub">Sign in to its admin page with your Tessh account.</p>
<div class="acts"><a class="btn primary grow" href="/admin">Open the admin page</a></div></section>`;
  } else if (!setupLive(env)) {
    body = `<section class="ocard">${MARK}<h3>This setup link has expired</h3>
<p class="sub">A setup link works for 24 hours.</p>${findIt(true)}</section>`;
  } else {
    // Filled in by start.js once the code after # checks out; without one, the help to find the link shows.
    body = `<section class="ocard start" data-start>${MARK}
<h3>${reset ? "Make a new owner account" : "Set up your server"}</h3>
<p class="sub">${
      reset
        ? `Make a Tessh account to own <span class="mono">${esc(host)}</span>. Your old account stays as a member.`
        : `Make your Tessh account here. It owns <span class="mono">${esc(host)}</span> and signs you in to its admin page too.`
    }</p>
<div data-ready hidden>
<div class="stack"><a class="btn primary" data-open href="#">Open in Tessh</a><a class="btn ghost" href="${DOWNLOAD}" rel="noopener">Get Tessh for Mac, iPhone, Android or Windows</a></div>
<div class="qrrow"><div class="qr" data-qr></div><p><b>On your phone?</b>Scan this with the camera. Tessh opens with everything filled in.</p></div>
<div class="lbl">Or type in the app: Your own server › Create account</div>
<div class="cmd"><code class="key"><span class="mono">${esc(host)}</span> · <span class="mono" data-code></span></code></div>
<p class="cap">Works once, for 24 hours.</p>
<p class="cap" data-localhost hidden>This page is open on this machine's own address. On another device, use the server's real address instead.</p>
</div>
<div data-missing hidden><p class="err" role="alert" data-why></p>${findIt(false)}</div>
</section>`;
  }
  return page({ title: `Set up · ${env.SETTINGS.name}`, body: `<main class="moment"><canvas data-field="moment" aria-hidden="true"></canvas>${body}</main>`, script: "start" });
}

/** POST /start/check `{code}`: the Open in Tessh link and its QR when the code is the live setup code. */
async function check(req: Request, env: Env): Promise<Response> {
  checkWrite(req, [new URL(originFor(req, env)).origin]);
  const b = await readJSON<{ code?: unknown }>(req);
  const code = typeof b?.code === "string" ? b.code : "";
  if (!env.SETUP) throw new HttpError("setup_code_wrong", 401, "This server isn't waiting to be set up.");
  checkSetupCode(env, code, clientIP(req));
  const origin = originFor(req, env);
  const shown = display(code);
  // No dash in the app link: apps up to 1.2 refuse a code with one and ignore the whole link.
  const link = `tessh://join?server=${encodeURIComponent(origin)}&code=${encodeURIComponent(shown.replace(/-/g, ""))}`;
  return json({ code: shown, link, qr: qrSVG(link) });
}

export async function startRoutes(req: Request, env: Env): Promise<Response> {
  const { pathname } = new URL(req.url);
  if (pathname === "/start/check" && req.method === "POST") return check(req, env);
  if (pathname !== "/start") return error("not_found", 404, "Not found");
  if (req.method !== "GET" && req.method !== "HEAD") return error("invalid_request", 405, "Method not allowed");
  return new Response(req.method === "HEAD" ? null : render(req, env), { headers: HEADERS });
}
