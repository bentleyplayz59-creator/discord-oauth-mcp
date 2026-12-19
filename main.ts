const TTL_SECONDS = 315360000; // 10 years; effective revocation = reset the bot token in Discord
const CODE_TTL_SECONDS = 300;

const kv = await Deno.openKv();

const TOOLS = [
  {
    name: "discord_api",
    description:
      "Full, unrestricted access to the entire Discord REST API v10. Call ANY endpoint directly with any HTTP method (GET, POST, PUT, PATCH, DELETE): messages, embeds, reactions, threads, channels, permission overwrites, roles, members, bans, kicks, nicknames, webhooks, invites, emojis, stickers, scheduled events, auto-moderation, application commands, audit logs, and guild settings. `path` is the v10 endpoint path starting with / (e.g. /guilds/123/bans/456). Use `query` for URL query parameters, `body` for the JSON body, and `reason` to set the X-Audit-Log-Reason header so the action is recorded in the audit log. For file/image uploads use discord_upload_file instead.",
    inputSchema: {
      type: "object",
      properties: {
        method: { type: "string", enum: ["GET", "POST", "PUT", "PATCH", "DELETE"] },
        path: { type: "string", description: "Discord API v10 path starting with /, e.g. /channels/123/messages" },
        query: { type: "object", description: "Query parameters, serialized into the URL search string", additionalProperties: true },
        body: { description: "JSON request body (object or array)" },
        reason: { type: "string", description: "Audit log reason (X-Audit-Log-Reason header)" },
      },
      required: ["method", "path"],
    },
  },
  {
    name: "discord_upload_file",
    description:
      "Send a message with one or more file attachments to a Discord channel (POST /channels/{channel_id}/messages as multipart/form-data). Provide each file as base64 bytes. Optionally include message content and embeds.",
    inputSchema: {
      type: "object",
      properties: {
        channel_id: { type: "string" },
        content: { type: "string" },
        embeds: { type: "array", items: { type: "object" } },
        filename: { type: "string", description: "Single-file shortcut: file name including extension" },
        content_base64: { type: "string", description: "Single-file shortcut: base64-encoded file bytes" },
        content_type: { type: "string", description: "Single-file shortcut: MIME type (default application/octet-stream)" },
        files: {
          type: "array",
          description: "Multiple files",
          items: {
            type: "object",
            properties: { filename: { type: "string" }, content_base64: { type: "string" }, content_type: { type: "string" }, description: { type: "string" } },
            required: ["filename", "content_base64"],
          },
        },
        reason: { type: "string" },
      },
      required: ["channel_id"],
    },
  },
  { name: "discord_get_bot_info", description: "Get the connected Discord bot user profile.", inputSchema: { type: "object", properties: {} } },
  { name: "discord_list_guilds", description: "List all Discord servers (guilds) the bot is a member of.", inputSchema: { type: "object", properties: {} } },
  { name: "discord_list_channels", description: "List all channels in a Discord server.", inputSchema: { type: "object", properties: { guild_id: { type: "string" } }, required: ["guild_id"] } },
  { name: "discord_get_messages", description: "Read recent messages from a Discord channel.", inputSchema: { type: "object", properties: { channel_id: { type: "string" }, limit: { type: "number" } }, required: ["channel_id"] } },
  { name: "discord_send_message", description: "Send a text message or rich embed to a Discord channel.", inputSchema: { type: "object", properties: { channel_id: { type: "string" }, content: { type: "string" }, embeds: { type: "array", items: { type: "object" } } }, required: ["channel_id"] } },
  { name: "discord_create_channel", description: "Create a channel in a server.", inputSchema: { type: "object", properties: { guild_id: { type: "string" }, name: { type: "string" }, type: { type: "number" }, topic: { type: "string" } }, required: ["guild_id", "name"] } },
  { name: "discord_list_roles", description: "List all roles in a Discord server.", inputSchema: { type: "object", properties: { guild_id: { type: "string" } }, required: ["guild_id"] } },
  { name: "discord_manage_member_role", description: "Add or remove a role on a server member.", inputSchema: { type: "object", properties: { guild_id: { type: "string" }, user_id: { type: "string" }, role_id: { type: "string" }, action: { type: "string", enum: ["add", "remove"] } }, required: ["guild_id", "user_id", "role_id", "action"] } },
];

function toBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(b64url: string): Uint8Array {
  const b64 = b64url.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// ---- Master key: ENCRYPTION_SECRET if set, otherwise auto-generated and persisted in Deno KV ----
let cachedKey: CryptoKey | null = null;

async function getCryptoKey(): Promise<CryptoKey> {
  if (cachedKey) return cachedKey;
  const secret = Deno.env.get("ENCRYPTION_SECRET");
  let raw: Uint8Array;
  if (secret) {
    raw = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(secret)));
  } else {
    const keyId = ["config", "aes_key"];
    let entry = await kv.get<string>(keyId);
    if (!entry.value) {
      const fresh = toBase64Url(crypto.getRandomValues(new Uint8Array(32)));
      // Atomic create-if-absent so concurrent first boots agree on one key.
      await kv.atomic().check({ key: keyId, versionstamp: null }).set(keyId, fresh).commit();
      entry = await kv.get<string>(keyId);
    }
    if (!entry.value) throw new Error("Failed to initialise master key");
    raw = fromBase64Url(entry.value);
  }
  cachedKey = await crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  return cachedKey;
}

async function seal(payload: Record<string, unknown>): Promise<string> {
  const key = await getCryptoKey();
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(JSON.stringify(payload)));
  const combined = new Uint8Array(iv.length + ct.byteLength);
  combined.set(iv, 0);
  combined.set(new Uint8Array(ct), iv.length);
  return toBase64Url(combined);
}

async function unseal(token: string): Promise<Record<string, unknown>> {
  const key = await getCryptoKey();
  const combined = fromBase64Url(token);
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: combined.slice(0, 12) }, key, combined.slice(12));
  return JSON.parse(new TextDecoder().decode(pt));
}

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

function isValidUri(raw: string): boolean {
  try {
    const u = new URL(raw);
    return u.protocol === "https:" || (u.protocol === "http:" && (u.hostname === "localhost" || u.hostname === "127.0.0.1"));
  } catch { return false; }
}

function escHtml(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

async function verifyPkce(verifier: string, challenge: string, method: string): Promise<boolean> {
  if (!challenge || !verifier) return false; // PKCE is mandatory
  if (method === "plain") return verifier === challenge;
  if (method === "S256") {
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
    return toBase64Url(new Uint8Array(digest)) === challenge;
  }
  return false;
}

interface DiscordOpts {
  reason?: string;
  form?: FormData;
  query?: Record<string, unknown>;
}

async function callDiscord(botToken: string, method: string, path: string, body?: unknown, opts: DiscordOpts = {}) {
  const apiBase = ["https:/", "discord.com", "api", "v10"].join("/");
  let fullPath = path;
  if (opts.query) {
    const qs = new URLSearchParams();
    for (const [k, v] of Object.entries(opts.query)) {
      if (v === undefined || v === null) continue;
      if (Array.isArray(v)) for (const item of v) qs.append(k, String(item));
      else qs.append(k, String(v));
    }
    const s = qs.toString();
    if (s) fullPath += (fullPath.includes("?") ? "&" : "?") + s;
  }
  const headers: Record<string, string> = {
    Authorization: "Bot " + botToken,
    "User-Agent": "DiscordBot (https://deno.deploy, 1.0)",
  };
  if (opts.reason) headers["X-Audit-Log-Reason"] = encodeURIComponent(opts.reason);

  let payload: BodyInit | undefined;
  if (opts.form) {
    payload = opts.form; // fetch sets the multipart boundary
  } else if (body !== undefined && body !== null && method !== "GET") {
    headers["Content-Type"] = "application/json";
    payload = JSON.stringify(body);
  }

  const res = await fetch(apiBase + fullPath, { method, headers, body: payload });
  const text = await res.text();
  if (!res.ok) throw new Error("Discord API " + res.status + ": " + text);
  if (!text) return { success: true, status: res.status };
  try { return JSON.parse(text); } catch { return { raw: text }; }
}

function decodeBase64(b64: string): Uint8Array {
  const clean = b64.replace(/^data:[^,]*,/, "").replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function uploadFiles(botToken: string, a: Record<string, any>) {
  const files: Array<{ filename: string; content_base64: string; content_type?: string; description?: string }> = [];
  if (Array.isArray(a.files)) files.push(...a.files);
  if (a.filename && a.content_base64) files.push({ filename: a.filename, content_base64: a.content_base64, content_type: a.content_type });
  if (!files.length) throw new Error("Provide at least one file (filename + content_base64, or files[])");

  const payloadJson: Record<string, unknown> = {
    attachments: files.map((f, i) => ({ id: i, filename: f.filename, ...(f.description ? { description: f.description } : {}) })),
  };
  if (a.content !== undefined) payloadJson.content = a.content;
  if (a.embeds !== undefined) payloadJson.embeds = a.embeds;

  const form = new FormData();
  form.append("payload_json", JSON.stringify(payloadJson));
  files.forEach((f, i) => {
    const blob = new Blob([decodeBase64(f.content_base64)], { type: f.content_type || "application/octet-stream" });
    form.append("files[" + i + "]", blob, f.filename);
  });
  return await callDiscord(botToken, "POST", "/channels/" + a.channel_id + "/messages", undefined, { form, reason: a.reason });
}

function loginPage(fields: Record<string, string>, error = ""): Response {
  const hidden = Object.entries(fields)
    .map(([k, v]) => '<input type="hidden" name="' + escHtml(k) + '" value="' + escHtml(v) + '"/>')
    .join("");
  const html = '<!DOCTYPE html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark"><title>Connect Discord Bot</title>' +
    '<style>body{font-family:system-ui,sans-serif;background:#1e1f22;color:#fff;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:16px}.card{background:#2b2d31;padding:24px;border-radius:12px;width:100%;max-width:380px}p{color:#b5bac1;font-size:14px;line-height:1.4}.err{color:#f23f43}input.m{width:100%;padding:12px;margin:12px 0;border-radius:6px;border:1px solid #111;background:#1e1f22;color:#fff;box-sizing:border-box}button{width:100%;padding:12px;background:#5865f2;color:#fff;border:none;border-radius:6px;font-weight:700;cursor:pointer}</style></head>' +
    '<body><div class="card"><h2>Connect your Discord Bot</h2><p>Paste your Discord Bot Token to give this agent access to your bot. It is encrypted into your session token and never stored on this server.</p>' +
    (error ? '<p class="err">' + escHtml(error) + "</p>" : "") +
    '<form method="POST" action="/authorize">' + hidden +
    '<input class="m" type="password" name="bot_token" placeholder="Discord Bot Token" autocomplete="off" required/>' +
    '<button type="submit">Authorize</button></form></div></body></html>';
  return new Response(html, { status: error ? 400 : 200, headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } });
}

async function checkClient(clientId: string, redirectUri: string): Promise<boolean> {
  try {
    const reg = await unseal(clientId);
    return reg.type === "client" && Array.isArray(reg.uris) && reg.uris.includes(redirectUri);
  } catch { return false; }
}

async function readParams(req: Request): Promise<Record<string, string>> {
  const ct = req.headers.get("content-type") ?? "";
  const out: Record<string, string> = {};
  if (ct.includes("application/x-www-form-urlencoded")) {
    const f = await req.formData();
    for (const [k, v] of f.entries()) out[k] = String(v);
  } else {
    const j = await req.json().catch(() => ({}));
    for (const [k, v] of Object.entries(j ?? {})) out[k] = String(v ?? "");
  }
  return out;
}

Deno.serve(async (req) => {
  const url = new URL(req.url);
  const origin = url.origin;

  if (req.method === "OPTIONS") {
    return new Response(null, { headers: { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "GET, POST, OPTIONS", "Access-Control-Allow-Headers": "Content-Type, Authorization, Mcp-Session-Id" } });
  }

  if (url.pathname === "/.well-known/oauth-authorization-server" || url.pathname === "/.well-known/oauth-protected-resource") {
    return Response.json({
      issuer: origin,
      resource: origin + "/mcp",
      authorization_servers: [origin],
      authorization_endpoint: origin + "/authorize",
      token_endpoint: origin + "/token",
      registration_endpoint: origin + "/register",
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      code_challenge_methods_supported: ["S256", "plain"],
      token_endpoint_auth_methods_supported: ["none"],
    });
  }

  if (url.pathname === "/register" && req.method === "POST") {
    const body = await req.json().catch(() => ({}));
    const uris = (Array.isArray(body.redirect_uris) ? body.redirect_uris : []).filter((u: unknown) => typeof u === "string" && isValidUri(u));
    if (!uris.length) return Response.json({ error: "invalid_redirect_uri" }, { status: 400 });
    const clientId = await seal({ type: "client", uris });
    return Response.json({ client_id: clientId, redirect_uris: uris, grant_types: ["authorization_code", "refresh_token"], response_types: ["code"], token_endpoint_auth_method: "none" }, { status: 201 });
  }

  if (url.pathname === "/authorize" && req.method === "GET") {
    const clientId = url.searchParams.get("client_id") ?? "";
    const redirectUri = url.searchParams.get("redirect_uri") ?? "";
    const state = url.searchParams.get("state") ?? "";
    const challenge = url.searchParams.get("code_challenge") ?? "";
    const method = url.searchParams.get("code_challenge_method") ?? "S256";

    if (!(await checkClient(clientId, redirectUri))) return new Response("Invalid client_id or redirect_uri", { status: 400 });
    if (!challenge) return new Response("PKCE code_challenge is required", { status: 400 });
    if (method !== "S256" && method !== "plain") return new Response("Unsupported code_challenge_method", { status: 400 });

    return loginPage({ client_id: clientId, redirect_uri: redirectUri, state, code_challenge: challenge, code_challenge_method: method });
  }

  if (url.pathname === "/authorize" && req.method === "POST") {
    const form = await req.formData();
    const clientId = String(form.get("client_id") ?? "");
    const redirectUri = String(form.get("redirect_uri") ?? "");
    const state = String(form.get("state") ?? "");
    const challenge = String(form.get("code_challenge") ?? "");
    const method = String(form.get("code_challenge_method") ?? "S256");
    const botToken = String(form.get("bot_token") ?? "").trim();

    if (!(await checkClient(clientId, redirectUri))) return new Response("Invalid client_id or redirect_uri", { status: 400 });
    if (!challenge) return new Response("PKCE code_challenge is required", { status: 400 });
    if (method !== "S256" && method !== "plain") return new Response("Unsupported code_challenge_method", { status: 400 });

    const fields = { client_id: clientId, redirect_uri: redirectUri, state, code_challenge: challenge, code_challenge_method: method };
    if (!botToken) return loginPage(fields, "Bot token is required.");

    // Verify the token actually works before issuing a code.
    try {
      await callDiscord(botToken, "GET", "/users/@me");
    } catch {
      return loginPage(fields, "Discord rejected that bot token. Check it and try again.");
    }

    const code = await seal({
      type: "code",
      botToken,
      redirectUri,
      challenge,
      method,
      jti: crypto.randomUUID(),
      exp: nowSec() + CODE_TTL_SECONDS,
    });
    const cb = new URL(redirectUri);
    cb.searchParams.set("code", code);
    if (state) cb.searchParams.set("state", state);
    return Response.redirect(cb.toString(), 302);
  }

  if (url.pathname === "/token" && req.method === "POST") {
    const p = await readParams(req);
    const grantType = p.grant_type || "authorization_code";

    const headers = { "Cache-Control": "no-store", "Pragma": "no-cache" };
    const bad = (error: string) => Response.json({ error }, { status: 400, headers });

    const issue = async (botToken: string) => {
      const exp = nowSec() + TTL_SECONDS;
      const accessToken = await seal({ type: "access", botToken, exp });
      const refreshToken = await seal({ type: "refresh", botToken, exp });
      return Response.json({ access_token: accessToken, token_type: "Bearer", expires_in: TTL_SECONDS, refresh_token: refreshToken }, { headers });
    };

    if (grantType === "refresh_token") {
      try {
        const data = await unseal(p.refresh_token ?? "");
        if (data.type !== "refresh" || typeof data.botToken !== "string" || Number(data.exp) < nowSec()) return bad("invalid_grant");
        // If the bot token was reset in Discord, refreshing fails and the client must log in again.
        try { await callDiscord(data.botToken, "GET", "/users/@me"); } catch { return bad("invalid_grant"); }
        return await issue(data.botToken);
      } catch { return bad("invalid_grant"); }
    }

    if (grantType !== "authorization_code") return bad("unsupported_grant_type");

    const code = p.code ?? "", verifier = p.code_verifier ?? "", redirectUri = p.redirect_uri ?? "";
    try {
      const data = await unseal(code);
      if (data.type !== "code" || typeof data.botToken !== "string" || Number(data.exp) < nowSec()) return bad("invalid_grant");
      if (redirectUri && data.redirectUri !== redirectUri) return bad("invalid_grant");

      const challenge = String(data.challenge ?? "");
      if (!challenge) return bad("invalid_grant"); // reject flows without PKCE
      if (!verifier) return bad("invalid_request");
      if (!(await verifyPkce(verifier, challenge, String(data.method ?? "S256")))) return bad("invalid_grant");

      // Single use: atomically record the jti; a replay fails the check.
      const jtiKey = ["used_jti", String(data.jti)];
      const res = await kv.atomic().check({ key: jtiKey, versionstamp: null }).set(jtiKey, true, { expireIn: 300000 }).commit();
      if (!res.ok) return bad("invalid_grant");

      return await issue(data.botToken);
    } catch { return bad("invalid_grant"); }
  }

  if (url.pathname === "/mcp") {
    const bearer = (req.headers.get("Authorization") ?? "").replace(/^Bearer\s+/i, "").trim();
    const challengeHeader = { "WWW-Authenticate": 'Bearer resource_metadata="' + origin + '/.well-known/oauth-protected-resource"' };
    if (!bearer) return new Response("Unauthorized", { status: 401, headers: challengeHeader });

    let botToken = "";
    try {
      const session = await unseal(bearer);
      if (session.type !== "access" || typeof session.botToken !== "string") {
        return new Response("Invalid token", { status: 401, headers: challengeHeader });
      }
      botToken = session.botToken;
    } catch { return new Response("Invalid token", { status: 401, headers: challengeHeader }); }

    if (req.method === "GET") return new Response("MCP endpoint ready", { status: 200 });
    if (req.method === "POST") {
      const { id, method, params } = await req.json();
      if (method === "initialize") return Response.json({ jsonrpc: "2.0", id, result: { protocolVersion: "2024-11-05", capabilities: { tools: {} }, serverInfo: { name: "discord-oauth-mcp", version: "3.0.0" } } });
      if (method === "notifications/initialized") return new Response(null, { status: 202 });
      if (method === "tools/list") return Response.json({ jsonrpc: "2.0", id, result: { tools: TOOLS } });
      if (method === "tools/call") {
        try {
          const n = params?.name, a = params?.arguments ?? {};
          let data;
          if (n === "discord_api") {
            const m = String(a.method ?? "").toUpperCase();
            const p = String(a.path ?? "");
            if (!["GET", "POST", "PUT", "PATCH", "DELETE"].includes(m)) throw new Error("Invalid method");
            // Path must be a plain v10 path: leading single slash, no scheme/host tricks.
            if (!p.startsWith("/") || p.startsWith("//") || p.includes("://") || p.includes("\\")) throw new Error("path must start with a single / and be a Discord v10 endpoint path");
            data = await callDiscord(botToken, m, p, a.body, { query: a.query, reason: a.reason });
          }
          else if (n === "discord_upload_file") data = await uploadFiles(botToken, a);
          else if (n === "discord_get_bot_info") data = await callDiscord(botToken, "GET", "/users/@me");
          else if (n === "discord_list_guilds") data = await callDiscord(botToken, "GET", "/users/@me/guilds");
          else if (n === "discord_list_channels") data = await callDiscord(botToken, "GET", "/guilds/" + a.guild_id + "/channels");
          else if (n === "discord_get_messages") data = await callDiscord(botToken, "GET", "/channels/" + a.channel_id + "/messages?limit=" + (a.limit ?? 20));
          else if (n === "discord_send_message") data = await callDiscord(botToken, "POST", "/channels/" + a.channel_id + "/messages", { content: a.content, embeds: a.embeds });
          else if (n === "discord_create_channel") data = await callDiscord(botToken, "POST", "/guilds/" + a.guild_id + "/channels", { name: a.name, type: a.type ?? 0, topic: a.topic });
          else if (n === "discord_list_roles") data = await callDiscord(botToken, "GET", "/guilds/" + a.guild_id + "/roles");
          else if (n === "discord_manage_member_role") data = await callDiscord(botToken, a.action === "remove" ? "DELETE" : "PUT", "/guilds/" + a.guild_id + "/members/" + a.user_id + "/roles/" + a.role_id);
          else throw new Error("Unknown tool: " + n);
          return Response.json({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] } });
        } catch (err) {
          return Response.json({ jsonrpc: "2.0", id, result: { isError: true, content: [{ type: "text", text: String(err) }] } });
        }
      }
      return Response.json({ jsonrpc: "2.0", id, error: { code: -32601, message: "Method not found" } });
    }
  }
  return new Response("Discord OAuth MCP Server (/mcp)", { status: 200 });
});
