-- "Fim da página" é 95% ou mais: no celular a barra do navegador raramente deixa chegar aos 100% exatos.
do $$
declare f text := pg_get_functiondef('public.painel_resumo(timestamptz,timestamptz,text,text,text)'::regprocedure);
begin
  if position('v.rolagem >= p)' in f) = 0 then raise exception 'trecho não encontrado'; end if;
  execute replace(f, 'v.rolagem >= p)', 'v.rolagem >= least(p, 95))');
end $$;
