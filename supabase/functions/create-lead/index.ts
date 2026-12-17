import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

// A página chama por /cadastro (vercel.json), no mesmo domínio: não precisa liberar outros sites
const SITE = "https://links.grupodeltai.com.br";
const VALID_SOURCES = ["comunidade"];
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function jsonResponse(body: Record<string, unknown>, status: number): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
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

Deno.serve(async (req) => {
  if (req.method !== "POST") {
    return jsonResponse({ error: "Method not allowed" }, 405);
  }
  if (req.headers.get("Origin") !== SITE) {
    return jsonResponse({ error: "Origem não permitida" }, 403);
  }

  try {
    const body = await readJsonObject(req);
    if (!body) return jsonResponse({ error: "JSON inválido" }, 400);

    const { name, email, whatsapp, source } = body;

    // Validação
    if (typeof name !== "string" || typeof email !== "string" || typeof source !== "string") {
      return jsonResponse({ error: "Campos name, email e source são obrigatórios" }, 400);
    }

    const cleanedName = name.trim();
    const cleanedEmail = email.trim().toLowerCase();
    const cleanedSource = source.trim();
    const cleanedWhatsapp = typeof whatsapp === "string" ? whatsapp.trim() : "";

    if (!cleanedName || cleanedName.length > 120) {
      return jsonResponse({ error: "Nome inválido" }, 400);
    }

    if (!EMAIL_RE.test(cleanedEmail) || cleanedEmail.length > 254) {
      return jsonResponse({ error: "Email inválido" }, 400);
    }

    if (!VALID_SOURCES.includes(cleanedSource)) {
      return jsonResponse({ error: "Origem inválida" }, 400);
    }

    // Telefone sempre com o código do país: +5551999999999
    if (!/^\+[1-9]\d{6,14}$/.test(cleanedWhatsapp)) {
      return jsonResponse({ error: "Número de telefone inválido." }, 400);
    }

    // Validação do domínio via UserCheck
    const usercheckKey = Deno.env.get("USERCHECK_API_KEY");
    if (usercheckKey) {
      const domain = cleanedEmail.split("@")[1];
      try {
        const ucRes = await fetch(`https://api.usercheck.com/domain/${domain}`, {
          headers: { "Authorization": `Bearer ${usercheckKey}` }
        });
        if (ucRes.ok) {
          const ucData = await ucRes.json();
          if (ucData.disposable || !ucData.mx) {
            return jsonResponse({ error: "Por favor, use um email válido (não temporário)." }, 400);
          }
        }
      } catch {
        // Se UserCheck falhar, permite seguir (fallback gracioso)
      }
    }

    // Supabase client com service_role (server-side)
    const supabase = createClient(
      Deno.env.get("SUPABASE_URL")!,
      Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!
    );

    // quem envia de novo com os mesmos dados não vira um segundo contato
    const { data: igual } = await supabase.from("leads").select("id")
      .eq("email", cleanedEmail).eq("whatsapp", cleanedWhatsapp).eq("source", cleanedSource).limit(1);
    if (igual?.length) return jsonResponse({ success: true }, 200);

    const { error } = await supabase.from("leads").insert({
      name: cleanedName,
      email: cleanedEmail,
      whatsapp: cleanedWhatsapp,
      source: cleanedSource,
    });

    if (error) {
      return jsonResponse({ error: "Erro ao salvar lead" }, 500);
    }

    return jsonResponse({ success: true }, 201);
  } catch {
    return jsonResponse({ error: "Erro interno" }, 500);
  }
});
