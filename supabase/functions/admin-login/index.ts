import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

function getCorsHeaders(req: Request) {
  const allowedOrigins = (Deno.env.get("ALLOWED_ORIGINS") || "*").split(",");
  const origin = req.headers.get("Origin") || "";
  const allowOrigin = allowedOrigins.includes("*") ? "*" : (allowedOrigins.includes(origin) ? origin : "null");
  return {
    "Access-Control-Allow-Origin": allowOrigin,
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
  };
}

function jsonResponse(req: Request, body: Record<string, unknown>, status: number): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...getCorsHeaders(req), "Content-Type": "application/json" },
  });
}

async function readJsonObject(req: Request): Promise<Record<string, unknown> | null> {
  try {
    const body = await req.json();
    return body && typeof body === "object" && !Array.isArray(body) ? body : null;
  } catch {
    return null;
  }
}

// Senha: PBKDF2 com sal. O formato antigo (SHA-256 puro) ainda é aceito e trocado no primeiro login certo.
const ITERACOES = 210000;

function hex(bytes: Uint8Array): string {
  return Array.from(bytes).map(b => b.toString(16).padStart(2, "0")).join("");
}

async function sha256(text: string): Promise<string> {
  return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text))));
}

async function pbkdf2(password: string, saltHex: string, iterations: number): Promise<string> {
  const salt = Uint8Array.from(saltHex.match(/../g) || [], h => parseInt(h, 16));
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  return hex(new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations }, key, 256)));
}

async function hashPassword(password: string): Promise<string> {
  const salt = hex(crypto.getRandomValues(new Uint8Array(16)));
  return `pbkdf2$${ITERACOES}$${salt}$${await pbkdf2(password, salt, ITERACOES)}`;
}

function sameText(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function checkPassword(password: string, stored: string): Promise<boolean> {
  const [tipo, iter, salt, hash] = stored.split("$");
  if (tipo === "pbkdf2") return sameText(await pbkdf2(password, salt, Number(iter)), hash);
  return sameText(await sha256(password), stored);
}

// Limite de tentativas em 15 minutos: 5 erros por conexão, 30 por usuário
const JANELA_MS = 15 * 60000;

// JWT manual usando Web Crypto (sem djwt)
function base64url(data: Uint8Array): string {
  return btoa(String.fromCharCode(...data))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function createJWT(payload: Record<string, unknown>, secret: string): Promise<string> {
  const header = { alg: "HS256", typ: "JWT" };
  const enc = new TextEncoder();

  const headerB64 = base64url(enc.encode(JSON.stringify(header)));
  const payloadB64 = base64url(enc.encode(JSON.stringify(payload)));
  const signingInput = `${headerB64}.${payloadB64}`;

  const key = await crypto.subtle.importKey(
    "raw", enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );

  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(signingInput));
  const sigB64 = base64url(new Uint8Array(sig));

  return `${signingInput}.${sigB64}`;
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: getCorsHeaders(req) });
  }

  if (req.method !== "POST") {
    return jsonResponse(req, { error: "Method not allowed" }, 405);
  }

  try {
    const body = await readJsonObject(req);
    if (!body) return jsonResponse(req, { error: "JSON inválido" }, 400);

    const { username, password } = body;

    if (typeof username !== "string" || typeof password !== "string" || !username.trim() || !password) {
      return jsonResponse(req, { error: "Username e password são obrigatórios" }, 400);
    }

    const supabase = createClient(
      Deno.env.get("SUPABASE_URL")!,
      Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!
    );

    const login = username.trim().toLowerCase().slice(0, 80);
    const ip = req.headers.get("cf-connecting-ip") || (req.headers.get("x-forwarded-for") || "").split(",")[0].trim();
    const chaves = [`ip:${(await sha256(`${ip}|${Deno.env.get("ADMIN_JWT_SECRET")}`)).slice(0, 32)}`, `usuario:${login}`];
    const desde = new Date(Date.now() - JANELA_MS).toISOString();
    const contagens = await Promise.all(chaves.map(chave =>
      supabase.from("tentativas_login").select("id", { count: "exact", head: true }).eq("chave", chave).gte("criada_em", desde)));
    if (contagens.some(c => c.error)) throw new Error("limite indisponível");
    if ((contagens[0].count || 0) >= 5 || (contagens[1].count || 0) >= 30) {
      return jsonResponse(req, { error: "Muitas tentativas. Espera 15 minutos e tenta de novo." }, 429);
    }

    const { data: user, error } = await supabase
      .from("admin_users")
      .select("*")
      .eq("username", login)
      .maybeSingle();
    if (error) throw error;

    if (!user || !(await checkPassword(password, user.password_hash))) {
      await supabase.from("tentativas_login").insert(chaves.map(chave => ({ chave })));
      return jsonResponse(req, { error: "Usuário ou senha incorretos" }, 401);
    }

    // entrou: zera a contagem desta conexão, limpa as antigas e atualiza o formato da senha
    await supabase.from("tentativas_login").delete().eq("chave", chaves[0]);
    await supabase.from("tentativas_login").delete().lt("criada_em", desde);
    if (!user.password_hash.startsWith("pbkdf2$")) {
      await supabase.from("admin_users").update({ password_hash: await hashPassword(password) }).eq("id", user.id);
    }

    const secret = Deno.env.get("ADMIN_JWT_SECRET");
    if (!secret) {
      return jsonResponse(req, { error: "Erro de configuração do servidor" }, 500);
    }
    const now = Math.floor(Date.now() / 1000);
    const token = await createJWT(
      { sub: user.id.toString(), username: user.username, iat: now, exp: now + 86400 },
      secret
    );

    return jsonResponse(req, { token, username: user.username }, 200);
  } catch {
    return jsonResponse(req, { error: "Erro interno" }, 500);
  }
});
