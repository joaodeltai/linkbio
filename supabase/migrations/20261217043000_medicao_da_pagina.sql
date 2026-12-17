-- Medição própria da página de links: visitas anônimas, cliques, vídeos e limite de tentativas no login.
-- Nenhuma tabela é pública: só as funções do servidor (service_role) leem e gravam.

create table public.visitas (
  id uuid primary key,
  criada_em timestamptz not null default now(),
  atualizada_em timestamptz not null default now(),
  origem text not null default 'direto',
  video text,
  campanha text,
  aparelho text not null check (aparelho in ('celular', 'computador')),
  app text,
  sistema text,
  idioma text,
  largura int,
  altura int,
  rolagem smallint not null default 0 check (rolagem between 0 and 100),
  segundos int not null default 0 check (segundos >= 0),
  blocos jsonb not null default '{}'::jsonb
);
comment on table public.visitas is 'Uma linha por abertura da página. Sem cookie, sem IP, sem identificar a pessoa. blocos = segundos na tela por bloco.';
create index visitas_criada_em on public.visitas (criada_em desc);

create table public.cliques (
  id bigint generated always as identity primary key,
  visita_id uuid not null references public.visitas (id) on delete cascade,
  n smallint not null,
  criado_em timestamptz not null default now(),
  aos_segundos int not null default 0,
  bloco text not null,
  parte smallint not null default 0,
  x real check (x between 0 and 1),
  y real check (y between 0 and 1),
  alvo text,
  destino text,
  unique (visita_id, n)
);
comment on table public.cliques is 'x e y são a posição dentro do bloco (0 a 1). alvo nulo = toque onde não há botão. destino nulo ou começando com # = não sai da página.';

create table public.videos (
  slug text primary key check (slug ~ '^[a-z0-9-]{1,40}$'),
  titulo text not null check (char_length(titulo) between 1 and 120),
  criado_em timestamptz not null default now()
);

create table public.tentativas_login (
  id bigint generated always as identity primary key,
  chave text not null,
  criada_em timestamptz not null default now()
);
create index tentativas_login_chave on public.tentativas_login (chave, criada_em desc);

alter table public.visitas enable row level security;
alter table public.cliques enable row level security;
alter table public.videos enable row level security;
alter table public.tentativas_login enable row level security;
revoke all on public.visitas, public.cliques, public.videos, public.tentativas_login from anon, authenticated;
grant select, insert, update, delete on public.visitas, public.cliques, public.videos, public.tentativas_login to service_role;

-- A página manda o retrato acumulado da visita várias vezes; repetir não duplica nada.
create function public.registrar_visita(p jsonb) returns void
language plpgsql set search_path = '' as $$
declare v_id uuid := (p->>'id')::uuid;
begin
  insert into public.visitas as v (id, origem, video, campanha, aparelho, app, sistema, idioma, largura, altura, rolagem, segundos, blocos)
  values (v_id, p->>'origem', p->>'video', p->>'campanha', p->>'aparelho', p->>'app', p->>'sistema', p->>'idioma',
          (p->>'largura')::int, (p->>'altura')::int, (p->>'rolagem')::smallint, (p->>'segundos')::int, p->'blocos')
  on conflict (id) do update set
    atualizada_em = now(),
    rolagem = greatest(v.rolagem, excluded.rolagem),
    blocos = case when excluded.segundos >= v.segundos then excluded.blocos else v.blocos end,
    segundos = greatest(v.segundos, excluded.segundos)
  where v.criada_em > now() - interval '1 day';

  insert into public.cliques (visita_id, n, aos_segundos, bloco, parte, x, y, alvo, destino)
  select v_id, c.n, c.s, c.b, c.p, c.x, c.y, c.alvo, c.destino
  from jsonb_to_recordset(p->'cliques') as c(n smallint, s int, b text, p smallint, x real, y real, alvo text, destino text)
  on conflict (visita_id, n) do nothing;
end $$;

-- Filtro comum a todas as telas do painel. p_origem 'v:nome' filtra por vídeo.
create function public.visitas_filtradas(p_de timestamptz, p_ate timestamptz, p_aparelho text, p_origem text)
returns setof public.visitas language sql stable set search_path = '' as $$
  select * from public.visitas
  where criada_em >= p_de and criada_em < p_ate
    and (p_aparelho is null or aparelho = p_aparelho)
    and (p_origem is null
         or (p_origem like 'v:%' and video = substr(p_origem, 3))
         or (p_origem not like 'v:%' and origem = p_origem))
$$;

create function public.painel_totais(p_de timestamptz, p_ate timestamptz, p_aparelho text, p_origem text)
returns jsonb language sql stable set search_path = '' as $$
  with v as materialized (select * from public.visitas_filtradas(p_de, p_ate, p_aparelho, p_origem)),
  c as materialized (select c.* from public.cliques c join v on v.id = c.visita_id where c.alvo is not null)
  select jsonb_build_object(
    'visitas', (select count(*) from v),
    'cliques', (select count(*) from c),
    'sairam', (select count(distinct visita_id) from c where destino not like '#%'),
    'segundos', (select coalesce(round(avg(segundos)), 0) from v),
    'mediana', (select coalesce(round(percentile_cont(0.5) within group (order by segundos)), 0) from v),
    'rolagem', (select coalesce(round(avg(rolagem)), 0) from v))
$$;

create function public.painel_resumo(p_de timestamptz, p_ate timestamptz, p_aparelho text, p_origem text, p_passo text)
returns jsonb language sql stable set search_path = '' as $$
  with v as materialized (select * from public.visitas_filtradas(p_de, p_ate, p_aparelho, p_origem)),
  c as materialized (select c.* from public.cliques c join v on v.id = c.visita_id),
  saida as (select distinct visita_id from c where alvo is not null and destino not like '#%'),
  t as (
    select g as momento from generate_series(
      date_trunc(p_passo, p_de at time zone 'America/Sao_Paulo'),
      date_trunc(p_passo, (p_ate - interval '1 second') at time zone 'America/Sao_Paulo'),
      case p_passo when 'hour' then interval '1 hour' else interval '1 day' end) g
  ),
  vt as (select date_trunc(p_passo, v.criada_em at time zone 'America/Sao_Paulo') as momento, v.id, s.visita_id is not null as saiu
         from v left join saida s on s.visita_id = v.id),
  visto as (select b.key as bloco, count(*) as viram, round(avg(b.value::numeric)) as segundos
            from v, jsonb_each_text(v.blocos) b group by 1),
  clicado as (select bloco, count(*) filter (where alvo is not null) as cliques,
                     count(distinct visita_id) filter (where alvo is not null) as clicaram,
                     count(*) filter (where alvo is null) as vazios
              from c group by 1)
  select jsonb_build_object(
    'serie', (select coalesce(jsonb_agg(jsonb_build_object('t', x.momento, 'visitas', x.visitas, 'sairam', x.sairam) order by x.momento), '[]')
              from (select t.momento, count(vt.id) as visitas, count(*) filter (where vt.saiu) as sairam
                    from t left join vt on vt.momento = t.momento group by 1) x),
    'blocos', (select coalesce(jsonb_object_agg(bloco, jsonb_build_object(
                 'viram', coalesce(viram, 0), 'segundos', coalesce(segundos, 0), 'cliques', coalesce(cliques, 0),
                 'clicaram', coalesce(clicaram, 0), 'vazios', coalesce(vazios, 0))), '{}')
               from visto full join clicado using (bloco)),
    'botoes', (select coalesce(jsonb_agg(jsonb_build_object('alvo', b.alvo, 'bloco', b.bloco, 'destino', b.destino, 'cliques', b.cliques, 'visitas', b.visitas) order by b.cliques desc, b.alvo), '[]')
               from (select alvo, bloco, max(destino) as destino, count(*) as cliques, count(distinct visita_id) as visitas
                     from c where alvo is not null group by 1, 2) b),
    'rolagem', (select jsonb_agg((select count(*) from v where v.rolagem >= p) order by p) from generate_series(0, 100, 10) p),
    'fim', (select count(*) from v where rolagem >= 95),
    'origens', (select coalesce(jsonb_agg(jsonb_build_object('nome', o.origem, 'visitas', o.visitas, 'sairam', o.sairam) order by o.visitas desc, o.origem), '[]')
                from (select v.origem, count(*) as visitas, count(s.visita_id) as sairam from v left join saida s on s.visita_id = v.id group by 1) o),
    'aparelhos', (select coalesce(jsonb_agg(jsonb_build_object('nome', a.nome, 'visitas', a.visitas, 'sairam', a.sairam) order by a.visitas desc, a.nome), '[]')
                  from (select concat_ws(', ', v.sistema, v.app) as nome, count(*) as visitas, count(s.visita_id) as sairam from v left join saida s on s.visita_id = v.id group by 1) a))
$$;

create function public.painel_calor(p_de timestamptz, p_ate timestamptz, p_aparelho text, p_origem text)
returns jsonb language sql stable set search_path = '' as $$
  select coalesce(jsonb_agg(jsonb_build_array(q.bloco, q.parte, round(q.x::numeric, 3), round(q.y::numeric, 3), q.alvo)), '[]')
  from (select c.* from public.cliques c join public.visitas_filtradas(p_de, p_ate, p_aparelho, p_origem) v on v.id = c.visita_id
        where c.x is not null and c.y is not null order by c.id desc limit 8000) q
$$;

create function public.painel_visitas(p_de timestamptz, p_ate timestamptz, p_aparelho text, p_origem text, p_limite int, p_pular int)
returns jsonb language sql stable set search_path = '' as $$
  select coalesce(jsonb_agg(to_jsonb(v) || jsonb_build_object('cliques', (
      select coalesce(jsonb_agg(jsonb_build_object('s', c.aos_segundos, 'bloco', c.bloco, 'alvo', c.alvo, 'destino', c.destino) order by c.n), '[]')
      from public.cliques c where c.visita_id = v.id)) order by v.criada_em desc), '[]')
  from (select * from public.visitas_filtradas(p_de, p_ate, p_aparelho, p_origem) order by criada_em desc limit p_limite offset p_pular) v
$$;

create function public.painel_videos() returns jsonb language sql stable set search_path = '' as $$
  select coalesce(jsonb_agg(jsonb_build_object('slug', x.slug, 'titulo', x.titulo, 'criado_em', x.criado_em, 'visitas', x.visitas,
           'sairam', x.sairam, 'segundos', x.segundos, 'rolagem', x.rolagem) order by x.criado_em desc nulls last, x.slug), '[]')
  from (
    select coalesce(d.slug, v.video) as slug, d.titulo, d.criado_em, count(v.id) as visitas,
           count(v.id) filter (where exists (select 1 from public.cliques c where c.visita_id = v.id and c.alvo is not null and c.destino not like '#%')) as sairam,
           coalesce(round(avg(v.segundos)), 0) as segundos, coalesce(round(avg(v.rolagem)), 0) as rolagem
    from public.videos d full join (select * from public.visitas where video is not null) v on v.video = d.slug
    group by 1, 2, 3) x
$$;

revoke execute on function public.registrar_visita(jsonb), public.visitas_filtradas(timestamptz, timestamptz, text, text),
  public.painel_totais(timestamptz, timestamptz, text, text), public.painel_resumo(timestamptz, timestamptz, text, text, text),
  public.painel_calor(timestamptz, timestamptz, text, text), public.painel_visitas(timestamptz, timestamptz, text, text, int, int),
  public.painel_videos() from public, anon, authenticated;
grant execute on function public.registrar_visita(jsonb), public.visitas_filtradas(timestamptz, timestamptz, text, text),
  public.painel_totais(timestamptz, timestamptz, text, text), public.painel_resumo(timestamptz, timestamptz, text, text, text),
  public.painel_calor(timestamptz, timestamptz, text, text), public.painel_visitas(timestamptz, timestamptz, text, text, int, int),
  public.painel_videos() to service_role;
