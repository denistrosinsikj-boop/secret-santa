-- ============================================================
--  Таємний Санта: база даних для Supabase
--  1. Знайдіть нижче рядок  ЗМІНІТЬ_ЦЕЙ_ПАРОЛЬ  і впишіть свій
--     пароль організатора (щонайменше 8 символів, нікому не кажіть).
--  2. Вставте весь цей текст у SQL Editor у Supabase і натисніть Run.
-- ============================================================

create extension if not exists pgcrypto with schema extensions;

create table if not exists ss_players (
  id           uuid primary key default gen_random_uuid(),
  name         text not null,
  name_key     text not null unique,
  pin_hash     text not null,
  wishes       text not null default '',
  avoid        text not null default '',
  joined_at    timestamptz not null default now(),
  fails        int not null default 0,
  locked_until timestamptz
);

create table if not exists ss_settings (
  id                 int primary key default 1 check (id = 1),
  expected           int,
  budget             text not null default '',
  event_date         text not null default '',
  admin_hash         text not null,
  admin_fails        int not null default 0,
  admin_locked_until timestamptz
);

create table if not exists ss_pairs (
  giver    uuid primary key references ss_players(id) on delete cascade,
  receiver uuid not null references ss_players(id) on delete cascade
);

-- Таблиці закриті: читати й писати можна лише через функції нижче.
alter table ss_players  enable row level security;
alter table ss_settings enable row level security;
alter table ss_pairs    enable row level security;
revoke all on ss_players, ss_settings, ss_pairs from public, anon, authenticated;

insert into ss_settings (id, admin_hash)
values (1, extensions.crypt('ЗМІНІТЬ_ЦЕЙ_ПАРОЛЬ', extensions.gen_salt('bf')))
on conflict (id) do update set admin_hash = excluded.admin_hash, admin_fails = 0, admin_locked_until = null;

-- ---------- внутрішні функції ----------

create or replace function ss_key(t text) returns text
language sql immutable as $$ select lower(regexp_replace(btrim(coalesce(t,'')), '\s+', ' ', 'g')) $$;

create or replace function ss_auth(p_name text, p_pin text, out pid uuid, out err text)
language plpgsql security definer set search_path = public, extensions as $$
declare p ss_players;
begin
  select * into p from ss_players where name_key = ss_key(p_name) for update;
  if not found then err := 'bad_login'; return; end if;
  if p.locked_until is not null and p.locked_until > now() then err := 'locked'; return; end if;
  if p.pin_hash = crypt(coalesce(p_pin,''), p.pin_hash) then
    if p.fails <> 0 then update ss_players set fails = 0, locked_until = null where id = p.id; end if;
    pid := p.id; return;
  end if;
  update ss_players
     set fails = case when fails + 1 >= 5 then 0 else fails + 1 end,
         locked_until = case when fails + 1 >= 5 then now() + interval '15 minutes' else locked_until end
   where id = p.id;
  err := 'bad_login';
end $$;

create or replace function ss_admin_ok(p_pass text) returns text
language plpgsql security definer set search_path = public, extensions as $$
declare s ss_settings;
begin
  select * into s from ss_settings where id = 1 for update;
  if s.admin_locked_until is not null and s.admin_locked_until > now() then return 'locked'; end if;
  if s.admin_hash = crypt(coalesce(p_pass,''), s.admin_hash) then
    if s.admin_fails <> 0 then update ss_settings set admin_fails = 0, admin_locked_until = null where id = 1; end if;
    return null;
  end if;
  update ss_settings
     set admin_fails = case when admin_fails + 1 >= 5 then 0 else admin_fails + 1 end,
         admin_locked_until = case when admin_fails + 1 >= 5 then now() + interval '15 minutes' else admin_locked_until end
   where id = 1;
  return 'bad_login';
end $$;

create or replace function ss_info() returns json
language sql security definer set search_path = public as $$
  select json_build_object(
    'count',    (select count(*) from ss_players),
    'expected', s.expected,
    'budget',   s.budget,
    'date',     s.event_date,
    'drawn',    exists(select 1 from ss_pairs))
  from ss_settings s where s.id = 1
$$;

create or replace function ss_players_list() returns json
language sql security definer set search_path = public as $$
  select coalesce(json_agg(json_build_object(
           'name', p.name,
           'has_wishes', length(btrim(p.wishes)) > 0,
           'in_draw', exists(select 1 from ss_pairs x where x.giver = p.id))
         order by p.joined_at), '[]'::json)
  from ss_players p
$$;

-- Жеребкування: випадкове коло, ніхто не дарує собі, кожен отримує один подарунок.
create or replace function ss_do_draw() returns boolean
language plpgsql security definer set search_path = public as $$
declare ids uuid[]; n int;
begin
  select array_agg(id order by gen_random_uuid()) into ids from ss_players;
  n := coalesce(array_length(ids, 1), 0);
  if n < 2 then return false; end if;
  delete from ss_pairs where true;
  insert into ss_pairs (giver, receiver)
  select ids[i], ids[(i % n) + 1] from generate_series(1, n) as i;
  return true;
end $$;

create or replace function ss_maybe_draw() returns void
language plpgsql security definer set search_path = public as $$
declare e int;
begin
  select expected into e from ss_settings where id = 1;
  if e is not null and not exists(select 1 from ss_pairs)
     and (select count(*) from ss_players) >= e then
    perform ss_do_draw();
  end if;
end $$;

create or replace function ss_state_for(p_id uuid) returns json
language plpgsql security definer set search_path = public as $$
declare me ss_players; t ss_players;
begin
  select * into me from ss_players where id = p_id;
  select pl.* into t from ss_pairs pr join ss_players pl on pl.id = pr.receiver where pr.giver = p_id;
  return json_build_object(
    'me', json_build_object('name', me.name, 'wishes', me.wishes, 'avoid', me.avoid),
    'target', case when t.id is null then null
                   else json_build_object('name', t.name, 'wishes', t.wishes, 'avoid', t.avoid) end,
    'info', ss_info(),
    'players', ss_players_list());
end $$;

create or replace function ss_check_text(p_wishes text, p_avoid text) returns text
language sql immutable as $$
  select case
    when length(btrim(coalesce(p_wishes,''))) = 0 then 'wishes_required'
    when length(p_wishes) > 2000 then 'too_long'
    when length(coalesce(p_avoid,'')) > 1000 then 'too_long'
  end
$$;

-- ---------- функції для учасників ----------

create or replace function ss_public() returns json
language sql security definer set search_path = public as $$ select ss_info() $$;

create or replace function ss_register(p_name text, p_pin text, p_wishes text, p_avoid text) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare v text; nm text := regexp_replace(btrim(coalesce(p_name,'')), '\s+', ' ', 'g'); new_id uuid;
begin
  if length(nm) < 1 or length(nm) > 60 then return json_build_object('error','bad_name'); end if;
  if coalesce(p_pin,'') !~ '^[0-9]{4,8}$' then return json_build_object('error','bad_pin'); end if;
  v := ss_check_text(p_wishes, p_avoid);
  if v is not null then return json_build_object('error', v); end if;
  perform pg_advisory_xact_lock(7212025);
  if (select count(*) from ss_players) >= 200 then return json_build_object('error','full'); end if;
  if exists(select 1 from ss_players where name_key = ss_key(nm)) then
    return json_build_object('error','name_taken');
  end if;
  insert into ss_players (name, name_key, pin_hash, wishes, avoid)
  values (nm, ss_key(nm), crypt(p_pin, gen_salt('bf')), btrim(p_wishes), btrim(coalesce(p_avoid,'')))
  returning id into new_id;
  perform ss_maybe_draw();
  return ss_state_for(new_id);
end $$;

create or replace function ss_state(p_name text, p_pin text) returns json
language plpgsql security definer set search_path = public as $$
declare a record;
begin
  select * into a from ss_auth(p_name, p_pin);
  if a.err is not null then return json_build_object('error', a.err); end if;
  return ss_state_for(a.pid);
end $$;

create or replace function ss_update(p_name text, p_pin text, p_wishes text, p_avoid text) returns json
language plpgsql security definer set search_path = public as $$
declare a record; v text;
begin
  select * into a from ss_auth(p_name, p_pin);
  if a.err is not null then return json_build_object('error', a.err); end if;
  v := ss_check_text(p_wishes, p_avoid);
  if v is not null then return json_build_object('error', v); end if;
  update ss_players set wishes = btrim(p_wishes), avoid = btrim(coalesce(p_avoid,'')) where id = a.pid;
  return ss_state_for(a.pid);
end $$;

-- ---------- функції для організатора ----------

create or replace function ss_admin(p_pass text) returns json
language plpgsql security definer set search_path = public as $$
declare e text;
begin
  e := ss_admin_ok(p_pass);
  if e is not null then return json_build_object('error', e); end if;
  return json_build_object('info', ss_info(), 'players', ss_players_list());
end $$;

create or replace function ss_admin_config(p_pass text, p_expected int, p_budget text, p_date text) returns json
language plpgsql security definer set search_path = public as $$
declare e text;
begin
  e := ss_admin_ok(p_pass);
  if e is not null then return json_build_object('error', e); end if;
  if p_expected is not null and (p_expected < 2 or p_expected > 200) then
    return json_build_object('error','bad_expected');
  end if;
  perform pg_advisory_xact_lock(7212025);
  update ss_settings set expected = p_expected,
         budget = left(btrim(coalesce(p_budget,'')), 40),
         event_date = left(btrim(coalesce(p_date,'')), 60)
   where id = 1;
  perform ss_maybe_draw();
  return ss_admin(p_pass);
end $$;

create or replace function ss_admin_draw(p_pass text) returns json
language plpgsql security definer set search_path = public as $$
declare e text;
begin
  e := ss_admin_ok(p_pass);
  if e is not null then return json_build_object('error', e); end if;
  perform pg_advisory_xact_lock(7212025);
  if not ss_do_draw() then return json_build_object('error','few'); end if;
  return ss_admin(p_pass);
end $$;

create or replace function ss_admin_remove(p_pass text, p_name text) returns json
language plpgsql security definer set search_path = public as $$
declare e text;
begin
  e := ss_admin_ok(p_pass);
  if e is not null then return json_build_object('error', e); end if;
  delete from ss_players where name_key = ss_key(p_name);
  return ss_admin(p_pass);
end $$;

create or replace function ss_admin_reset_pin(p_pass text, p_name text, p_new_pin text) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare e text;
begin
  e := ss_admin_ok(p_pass);
  if e is not null then return json_build_object('error', e); end if;
  if coalesce(p_new_pin,'') !~ '^[0-9]{4,8}$' then return json_build_object('error','bad_pin'); end if;
  update ss_players set pin_hash = crypt(p_new_pin, gen_salt('bf')), fails = 0, locked_until = null
   where name_key = ss_key(p_name);
  return ss_admin(p_pass);
end $$;

-- ---------- доступи ----------

revoke all on function
  ss_key(text), ss_auth(text,text), ss_admin_ok(text), ss_info(), ss_players_list(),
  ss_do_draw(), ss_maybe_draw(), ss_state_for(uuid), ss_check_text(text,text),
  ss_public(), ss_register(text,text,text,text), ss_state(text,text), ss_update(text,text,text,text),
  ss_admin(text), ss_admin_config(text,int,text,text), ss_admin_draw(text),
  ss_admin_remove(text,text), ss_admin_reset_pin(text,text,text)
from public, anon, authenticated;

grant execute on function
  ss_public(), ss_register(text,text,text,text), ss_state(text,text), ss_update(text,text,text,text),
  ss_admin(text), ss_admin_config(text,int,text,text), ss_admin_draw(text),
  ss_admin_remove(text,text), ss_admin_reset_pin(text,text,text)
to anon, authenticated;
