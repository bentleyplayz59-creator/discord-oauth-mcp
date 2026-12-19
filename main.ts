const SECRET = Deno.env.get("ENCRYPTION_SECRET");
const BOT_TOKEN = Deno.env.get("DISCORD_BOT_TOKEN");
const ADMIN_PASS = Deno.env.get("ADMIN_PASSWORD");
const TTL_SECONDS = 86400;

const TOOLS = [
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
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(b64url: string): Uint8Array {
  const b64 = b64url.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function getCryptoKey(): Promise<CryptoKey> {
  if (!SECRET) throw new Error("Missing ENCRYPTION_SECRET");
  const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(SECRET));
  return crypto.subtle.importKey("raw", hash, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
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
  if (!challenge) return true;
  if (!verifier) return false;
  if (method === "plain") return verifier === challenge;
  if (method === "S256") {
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
    return toBase64Url(new Uint8Array(digest)) === challenge;
  }
  return false;
}

async function callDiscord(method: string, path: string, body?: unknown) {
  if (!BOT_TOKEN) throw new Error("Missing DISCORD_BOT_TOKEN");
  const apiBase = ["https:/", "discord.com", "api", "v10"].join("/");
  const res = await fetch(apiBase + path, {
    method,
    headers: { Authorization: "Bot " + BOT_TOKEN, "Content-Type": "application/json", "User-Agent": "DiscordBot (https://deno.deploy, 1.0)" },
    body: body && method !== "GET" ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  if (!res.ok) throw new Error("Discord API " + res.status + ": " + text);
  return text ? JSON.parse(text) : { success: true };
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
      authorization_endpoint: origin + "/authorize",
      token_endpoint: origin + "/token",
      registration_endpoint: origin + "/register",
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code"],
      code_challenge_methods_supported: ["S256", "plain"],
      token_endpoint_auth_methods_supported: ["none", "client_secret_post"],
    });
  }

  if (url.pathname === "/register" && req.method === "POST") {
    const body = await req.json().catch(() => ({}));
    const uris = (Array.isArray(body.redirect_uris) ? body.redirect_uris : []).filter((u: unknown) => typeof u === "string" && isValidUri(u));
    if (!uris.length) return Response.json({ error: "invalid_redirect_uri" }, { status: 400 });
    const clientId = await seal({ uris });
    return Response.json({ client_id: clientId, redirect_uris: uris, grant_types: ["authorization_code"], response_types: ["code"], token_endpoint_auth_method: "none" }, { status: 201 });
  }

  if (url.pathname === "/authorize" && req.method === "GET") {
    const clientId = url.searchParams.get("client_id") ?? "";
    const redirectUri = url.searchParams.get("redirect_uri") ?? "";
    const state = url.searchParams.get("state") ?? "";
    const challenge = url.searchParams.get("code_challenge") ?? "";
    const method = url.searchParams.get("code_challenge_method") ?? "S256";

    try {
      const reg = await unseal(clientId);
      if (!Array.isArray(reg.uris) || !reg.uris.includes(redirectUri)) return new Response("Invalid redirect_uri", { status: 400 });
    } catch { return new Response("Invalid client_id", { status: 400 }); }

    const html = '<!DOCTYPE html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><title>Authorize Discord MCP</title>' +
      '<style>body{font-family:system-ui,sans-serif;background:#1e1f22;color:#fff;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:16px}.card{background:#2b2d31;padding:24px;border-radius:12px;width:100%;max-width:380px}input.m{width:100%;padding:12px;margin:12px 0;border-radius:6px;border:1px solid #111;background:#1e1f22;color:#fff;box-sizing:border-box;-webkit-text-security:disc}button{width:100%;padding:12px;background:#5865f2;color:#fff;border:none;border-radius:6px;font-weight:700;cursor:pointer}</style></head>' +
      '<body><div class="card"><h2>Authorize Discord MCP</h2><p>Enter admin passphrase to approve this agent.</p><form method="POST" action="/authorize">' +
      '<input type="hidden" name="client_id" value="' + escHtml(clientId) + '"/>' +
      '<input type="hidden" name="redirect_uri" value="' + escHtml(redirectUri) + '"/>' +
      '<input type="hidden" name="state" value="' + escHtml(state) + '"/>' +
      '<input type="hidden" name="code_challenge" value="' + escHtml(challenge) + '"/>' +
      '<input type="hidden" name="code_challenge_method" value="' + escHtml(method) + '"/>' +
      '<input class="m" type="text" name="passphrase" placeholder="Admin Passphrase" autocomplete="off" required/>' +
      '<button type="submit">Approve</button></form></div></body></html>';
    return new Response(html, { headers: { "Content-Type": "text/html" } });
  }

  if (url.pathname === "/authorize" && req.method === "POST") {
    const form = await req.formData();
    const clientId = String(form.get("client_id") ?? "");
    const redirectUri = String(form.get("redirect_uri") ?? "");
    const state = String(form.get("state") ?? "");
    const challenge = String(form.get("code_challenge") ?? "");
    const method = String(form.get("code_challenge_method") ?? "S256");
    const pass = String(form.get("passphrase") ?? "");

    try {
      const reg = await unseal(clientId);
      if (!Array.isArray(reg.uris) || !reg.uris.includes(redirectUri)) return new Response("Invalid redirect_uri", { status: 400 });
    } catch { return new Response("Invalid client_id", { status: 400 }); }

    if (!ADMIN_PASS || pass !== ADMIN_PASS) return new Response("Invalid passphrase", { status: 403 });

    const code = await seal({ type: "code", redirectUri, challenge, method, exp: Math.floor(Date.now() / 1000) + 300 });
    const cb = new URL(redirectUri);
    cb.searchParams.set("code", code);
    if (state) cb.searchParams.set("state", state);
    return Response.redirect(cb.toString(), 302);
  }

  if (url.pathname === "/token" && req.method === "POST") {
    const ct = req.headers.get("content-type") ?? "";
    let code = "", verifier = "", redirectUri = "";
    if (ct.includes("application/x-www-form-urlencoded")) {
      const f = await req.formData();
      code = String(f.get("code") ?? "");
      verifier = String(f.get("code_verifier") ?? "");
      redirectUri = String(f.get("redirect_uri") ?? "");
    } else {
      const j = await req.json().catch(() => ({}));
      code = String(j.code ?? "");
      verifier = String(j.code_verifier ?? "");
      redirectUri = String(j.redirect_uri ?? "");
    }

    try {
      const data = await unseal(code);
      if (data.type !== "code" || Number(data.exp) < Math.floor(Date.now() / 1000)) return Response.json({ error: "invalid_grant" }, { status: 400 });
      if (redirectUri && data.redirectUri !== redirectUri) return Response.json({ error: "invalid_grant" }, { status: 400 });
      const pkceOk = await verifyPkce(verifier, String(data.challenge ?? ""), String(data.method ?? "S256"));
      if (!pkceOk) return Response.json({ error: "invalid_grant" }, { status: 400 });

      const accessToken = await seal({ type: "access", exp: Math.floor(Date.now() / 1000) + TTL_SECONDS });
      return Response.json({ access_token: accessToken, token_type: "Bearer", expires_in: TTL_SECONDS });
    } catch { return Response.json({ error: "invalid_grant" }, { status: 400 }); }
  }

  if (url.pathname === "/mcp") {
    const bearer = (req.headers.get("Authorization") ?? "").replace(/^Bearer\s+/i, "").trim();
    if (!bearer) {
      return new Response("Unauthorized", { status: 401, headers: { "WWW-Authenticate": 'Bearer resource_metadata="' + origin + '/.well-known/oauth-protected-resource"' } });
    }
    try {
      const session = await unseal(bearer);
      if (session.type !== "access" || Number(session.exp) < Math.floor(Date.now() / 1000)) return new Response("Token expired", { status: 401 });
    } catch { return new Response("Invalid token", { status: 401 }); }

    if (req.method === "GET") return new Response("MCP endpoint ready", { status: 200 });
    if (req.method === "POST") {
      const { id, method, params } = await req.json();
      if (method === "initialize") return Response.json({ jsonrpc: "2.0", id, result: { protocolVersion: "2024-11-05", capabilities: { tools: {} }, serverInfo: { name: "discord-oauth-mcp", version: "1.0.0" } } });
      if (method === "notifications/initialized") return new Response(null, { status: 202 });
      if (method === "tools/list") return Response.json({ jsonrpc: "2.0", id, result: { tools: TOOLS } });
      if (method === "tools/call") {
        try {
          const n = params?.name, a = params?.arguments ?? {};
          let data;
          if (n === "discord_get_bot_info") data = await callDiscord("GET", "/users/@me");
          else if (n === "discord_list_guilds") data = await callDiscord("GET", "/users/@me/guilds");
          else if (n === "discord_list_channels") data = await callDiscord("GET", "/guilds/" + a.guild_id + "/channels");
          else if (n === "discord_get_messages") data = await callDiscord("GET", "/channels/" + a.channel_id + "/messages?limit=" + (a.limit ?? 20));
          else if (n === "discord_send_message") data = await callDiscord("POST", "/channels/" + a.channel_id + "/messages", { content: a.content, embeds: a.embeds });
          else if (n === "discord_create_channel") data = await callDiscord("POST", "/guilds/" + a.guild_id + "/channels", { name: a.name, type: a.type ?? 0, topic: a.topic });
          else if (n === "discord_list_roles") data = await callDiscord("GET", "/guilds/" + a.guild_id + "/roles");
          else if (n === "discord_manage_member_role") data = await callDiscord(a.action === "remove" ? "DELETE" : "PUT", "/guilds/" + a.guild_id + "/members/" + a.user_id + "/roles/" + a.role_id);
          else throw new Error("Unknown tool: " + n);
          return Response.json({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] } });
        } catch (err) {
          return Response.json({ jsonrpc: "2.0", id, result: { isError: true, content: [{ type: "text", text: String(err) }] } });
        }
      }
      return Response.json({ jsonrpc: "2.0", id, error: { code: -32601, message: "Method not found" } });
    }
  }
  return new Response("Admin-Gated Discord OAuth MCP Server (/mcp)", { status: 200 });
});
