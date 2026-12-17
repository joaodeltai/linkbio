// Recebe os dados de visita da página de links (medir.js). Não guarda IP nem o texto do navegador.
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const SITE = "https://links.grupodeltai.com.br";
const ROBOS = /bot|crawl|spider|slurp|preview|facebookexternalhit|facebookcatalog|lighthouse|pagespeed|headless|python|curl|wget|monitor/i;
const CHAVE = /^[a-z0-9-]{1,40}$/;

const ORIGENS: [RegExp, string][] = [
  [/(^|\.)instagram\.com$/, "instagram"],
  [/(^|\.)(facebook\.com|fb\.com|fb\.me)$/, "facebook"],
  [/(^|\.)(youtube\.com|youtu\.be)$/, "youtube"],
  [/(^|\.)tiktok\.com$/, "tiktok"],
  [/(^|\.)(linkedin\.com|lnkd\.in)$/, "linkedin"],
  [/(^|\.)(whatsapp\.com|wa\.me)$/, "whatsapp"],
  [/(^|\.)(t\.co|x\.com|twitter\.com)$/, "x"],
  [/(^|\.)threads\.(net|com)$/, "threads"],
  [/(^|\.)google\.[a-z.]+$/, "google"],
  [/(^|\.)bing\.com$/, "bing"],
  [/(^|\.)(chatgpt\.com|openai\.com)$/, "chatgpt"],
];

function inteiro(v: unknown, max: number): number {
  const n = Math.round(Number(v));
  return Number.isFinite(n) ? Math.min(Math.max(n, 0), max) : 0;
}

function fracao(v: unknown): number | null {
  return typeof v === "number" && v >= 0 && v <= 1 ? Math.round(v * 1000) / 1000 : null;
}

function texto(v: unknown, regra: RegExp): string | null {
  const s = typeof v === "string" ? v.trim().toLowerCase() : "";
  return regra.test(s) ? s : null;
}

function lerNavegador(ua: string) {
  const app = /Instagram/.test(ua) ? "Instagram"
    : /FBAN|FBAV/.test(ua) ? "Facebook"
    : /musical_ly|TikTok|BytedanceWebview/i.test(ua) ? "TikTok"
    : /LinkedInApp/.test(ua) ? "LinkedIn"
    : /Edg/.test(ua) ? "Edge"
    : /OPR|OPT\//.test(ua) ? "Opera"
    : /SamsungBrowser/.test(ua) ? "Samsung Internet"
    : /FxiOS|Firefox/.test(ua) ? "Firefox"
    : /CriOS|Chrome/.test(ua) ? "Chrome"
    : /Safari/.test(ua) ? "Safari" : "Outro navegador";
  const sistema = /iPhone/.test(ua) ? "iPhone"
    : /iPad/.test(ua) ? "iPad"
    : /Android/.test(ua) ? "Android"
    : /Windows/.test(ua) ? "Windows"
    : /Mac OS X|Macintosh/.test(ua) ? "Mac"
    : /Linux/.test(ua) ? "Linux" : "Outro sistema";
  return { app, sistema };
}

function lerOrigem(utm: string | null, ref: string | null, app: string): string {
  if (utm) return utm;
  if (ref) {
    const achada = ORIGENS.find(([regra]) => regra.test(ref));
    return achada ? achada[1] : ref.replace(/^www\./, "");
  }
  return ["Instagram", "Facebook", "TikTok", "LinkedIn"].includes(app) ? app.toLowerCase() : "direto";
}

const fim = (status: number) => new Response(null, { status, headers: { "Cache-Control": "no-store" } });

Deno.serve(async (req) => {
  if (req.method !== "POST") return fim(405);
  if (req.headers.get("Origin") !== SITE) return fim(403);
  const ua = req.headers.get("User-Agent") || "";
  if (!ua || ROBOS.test(ua)) return fim(204);

  try {
    const cru = await req.text();
    if (cru.length > 24000) return fim(413);
    const d = JSON.parse(cru);
    if (!d || typeof d !== "object" || !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(d.id)) return fim(400);

    const { app, sistema } = lerNavegador(ua);
    const largura = inteiro(d.w, 10000);

    const blocos: Record<string, number> = {};
    for (const [k, v] of Object.entries(d.b && typeof d.b === "object" ? d.b : {}).slice(0, 40)) {
      const s = inteiro(v, 21600);
      if (CHAVE.test(k) && s > 0) blocos[k] = s;
    }

    const cliques = (Array.isArray(d.c) ? d.c : []).slice(0, 100).flatMap((c: unknown, n: number) => {
      if (!Array.isArray(c) || !texto(c[1], CHAVE)) return [];
      return [{
        n, s: inteiro(c[0], 21600), b: texto(c[1], CHAVE), p: inteiro(c[2], 20),
        x: fracao(c[3]), y: fracao(c[4]), alvo: texto(c[5], CHAVE), destino: texto(c[6], /^[a-z0-9.#/_-]{1,80}$/),
      }];
    });

    const supabase = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
    const { error } = await supabase.rpc("registrar_visita", {
      p: {
        id: d.id,
        origem: lerOrigem(texto(d.o, /^[a-z0-9._-]{1,40}$/), texto(d.r, /^[a-z0-9.-]{1,80}$/), app),
        video: texto(d.v, CHAVE),
        campanha: texto(d.k, /^[a-z0-9._-]{1,60}$/),
        // a página muda de desenho em 720 px: o mapa de calor precisa separar por aí
        aparelho: largura > 0 && largura < 720 ? "celular" : "computador",
        app, sistema,
        idioma: d.l === "en" ? "en" : "pt",
        largura, altura: inteiro(d.h, 10000),
        rolagem: inteiro(d.s, 100),
        segundos: inteiro(d.t, 21600),
        blocos, cliques,
      },
    });
    return fim(error ? 500 : 204);
  } catch {
    return fim(400);
  }
});
