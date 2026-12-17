// Dados do painel: resumo, mapa de calor, visitas, vídeos e contatos. Só responde com o login do admin.
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

function getCorsHeaders(req: Request) {
  const allowedOrigins = (Deno.env.get("ALLOWED_ORIGINS") || "*").split(",");
  const origin = req.headers.get("Origin") || "";
  const allowOrigin = allowedOrigins.includes("*") ? "*" : (allowedOrigins.includes(origin) ? origin : "null");
  return {
    "Access-Control-Allow-Origin": allowOrigin,
    "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Admin-Token",
    "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
  };
}

function json(req: Request, body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...getCorsHeaders(req), "Content-Type": "application/json", "Cache-Control": "no-store" },
  });
}

function base64urlDecode(str: string): Uint8Array {
  str = str.replace(/-/g, "+").replace(/_/g, "/");
  while (str.length % 4) str += "=";
  return Uint8Array.from(atob(str), (c) => c.charCodeAt(0));
}

async function verifyToken(req: Request): Promise<boolean> {
  try {
    const parts = (req.headers.get("X-Admin-Token") || "").split(".");
    const secret = Deno.env.get("ADMIN_JWT_SECRET");
    if (parts.length !== 3 || !secret) return false;
    const enc = new TextEncoder();
    const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
    const valid = await crypto.subtle.verify("HMAC", key, base64urlDecode(parts[2]), enc.encode(`${parts[0]}.${parts[1]}`));
    if (!valid) return false;
    const header = JSON.parse(new TextDecoder().decode(base64urlDecode(parts[0])));
    if (header.alg !== "HS256" || header.typ !== "JWT") return false;
    const payload = JSON.parse(new TextDecoder().decode(base64urlDecode(parts[1])));
    return typeof payload.exp === "number" && payload.exp >= Math.floor(Date.now() / 1000) &&
      typeof payload.sub === "string" && !!payload.sub;
  } catch {
    return false;
  }
}

const DIA = 86400000;
const FUSO = 3 * 3600000; // Brasília, UTC-3 sem horário de verão

// "7" = hoje e os 6 dias anteriores; a comparação usa o mesmo tamanho, logo antes.
function periodo(nome: string, agora: number, primeira: number) {
  const hoje = Math.floor((agora - FUSO) / DIA) * DIA + FUSO;
  if (nome === "tudo") return { de: Math.min(primeira, hoje), ate: agora, antes: null, passo: "day" };
  const dias = ({ hoje: 1, "7": 7, "30": 30, "90": 90 } as Record<string, number>)[nome] || 7;
  const de = hoje - (dias - 1) * DIA;
  return { de, ate: agora, antes: { de: de - dias * DIA, ate: agora - dias * DIA }, passo: dias === 1 ? "hour" : "day" };
}

const SLUG = /^[a-z0-9-]{1,40}$/;

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: getCorsHeaders(req) });
  if (!(await verifyToken(req))) return json(req, { error: "Não autorizado" }, 401);

  const supabase = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
  const rpc = async (nome: string, args: Record<string, unknown> = {}) => {
    const { data, error } = await supabase.rpc(nome, args);
    if (error) throw error;
    return data;
  };

  try {
    const q = new URL(req.url).searchParams;
    const tela = q.get("tela");

    if (tela === "videos" && req.method === "POST") {
      const corpo = await req.json().catch(() => null);
      const titulo = typeof corpo?.titulo === "string" ? corpo.titulo.trim() : "";
      const slug = typeof corpo?.slug === "string" ? corpo.slug : "";
      if (!titulo || titulo.length > 120) return json(req, { error: "Escreve um nome de até 120 letras" }, 400);
      if (!SLUG.test(slug)) return json(req, { error: "O final do link só aceita letras sem acento, números e hífen" }, 400);
      const { error } = await supabase.from("videos").insert({ slug, titulo });
      if (error?.code === "23505") return json(req, { error: "Já existe um link com esse final" }, 409);
      if (error) throw error;
      return json(req, { ok: true }, 201);
    }
    if (tela === "videos" && req.method === "DELETE") {
      const slug = q.get("slug") || "";
      if (!SLUG.test(slug)) return json(req, { error: "Link inválido" }, 400);
      const { error } = await supabase.from("videos").delete().eq("slug", slug);
      if (error) throw error;
      return json(req, { ok: true });
    }
    if (req.method !== "GET") return json(req, { error: "Method not allowed" }, 405);

    if (tela === "videos") return json(req, await rpc("painel_videos"));

    if (tela === "contatos") {
      const pular = Math.max(0, parseInt(q.get("pular") || "0") || 0);
      // a busca entra num filtro montado em texto: fica só com o que nome, e-mail e telefone usam
      const busca = (q.get("busca") || "").replace(/[^\p{L}\p{N}@.+\- _]/gu, "").trim().slice(0, 60);
      const fonte = q.get("fonte") || "";
      let consulta = supabase.from("leads").select("id,name,email,whatsapp,source,created_at", { count: "exact" })
        .order("created_at", { ascending: false }).order("id", { ascending: false }).range(pular, pular + 49);
      if (busca) consulta = consulta.or(`name.ilike."%${busca}%",email.ilike."%${busca}%",whatsapp.ilike."%${busca}%"`);
      if (SLUG.test(fonte)) consulta = consulta.eq("source", fonte);
      const { data, count, error } = await consulta;
      if (error) throw error;
      return json(req, { total: count, itens: data });
    }

    const { data: primeira, error: erroPrimeira } = await supabase.from("visitas").select("criada_em").order("criada_em").limit(1).maybeSingle();
    if (erroPrimeira) throw erroPrimeira;
    const inicio = primeira ? Date.parse(primeira.criada_em) : Date.now();
    const p = periodo(q.get("periodo") || "7", Date.now(), inicio);
    const iso = (n: number) => new Date(n).toISOString();
    const aparelho = q.get("aparelho");
    const origem = q.get("origem");
    const filtro = {
      p_aparelho: aparelho === "celular" || aparelho === "computador" ? aparelho : null,
      p_origem: origem && /^(v:)?[a-z0-9._-]{1,80}$/.test(origem) ? origem : null,
    };
    const agora = { p_de: iso(p.de), p_ate: iso(p.ate), ...filtro };

    if (tela === "calor") {
      const [pontos, resumo] = await Promise.all([rpc("painel_calor", agora), rpc("painel_resumo", { ...agora, p_passo: p.passo })]);
      return json(req, { pontos, botoes: resumo.botoes, blocos: resumo.blocos, rolagem: resumo.rolagem });
    }
    if (tela === "visitas") {
      const pular = Math.max(0, parseInt(q.get("pular") || "0") || 0);
      const [itens, totais] = await Promise.all([rpc("painel_visitas", { ...agora, p_limite: 30, p_pular: pular }), rpc("painel_totais", agora)]);
      return json(req, { itens, total: totais.visitas });
    }
    if (tela === "resumo") {
      // só compara quando a medição já existia no período anterior inteiro
      const compara = p.antes && inicio <= p.antes.de + DIA;
      const [totais, antes, resumo, filtros] = await Promise.all([
        rpc("painel_totais", agora),
        compara ? rpc("painel_totais", { p_de: iso(p.antes!.de), p_ate: iso(p.antes!.ate), ...filtro }) : null,
        rpc("painel_resumo", { ...agora, p_passo: p.passo }),
        rpc("painel_resumo", { p_de: iso(p.de), p_ate: iso(p.ate), p_aparelho: null, p_origem: null, p_passo: p.passo }),
      ]);
      return json(req, { totais, antes, ...resumo, passo: p.passo, desde: primeira ? primeira.criada_em : null,
        todasOrigens: filtros.origens.map((o: { nome: string }) => o.nome) });
    }
    return json(req, { error: "Tela desconhecida" }, 400);
  } catch {
    return json(req, { error: "Erro interno" }, 500);
  }
});
