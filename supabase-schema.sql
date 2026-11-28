-- ============================================================
-- 감성약국 직원 포털 · Supabase 스키마 v1
--  · 서버 검증 PIN(포털/관리자), 3기기 실시간 동기화, ntfy 토픽 보관
-- ============================================================

create extension if not exists pgcrypto with schema extensions;

-- ---------- 1. 설정(비밀) ----------
create table if not exists public.portal_config (
  id              text primary key default 'default',
  portal_pin_hash text not null,
  admin_pin_hash  text not null,
  ntfy_topic      text not null,
  store_name      text not null default '감성약국',
  updated_at      timestamptz not null default now()
);

insert into public.portal_config (id, portal_pin_hash, admin_pin_hash, ntfy_topic, store_name)
values ('default',
        extensions.crypt('0000', extensions.gen_salt('bf', 10)),
        extensions.crypt('9999', extensions.gen_salt('bf', 10)),
        'gamsung-rx-' || substr(replace(gen_random_uuid()::text, '-', ''), 1, 12),
        '감성약국')
on conflict (id) do nothing;

-- ---------- 2. 포털 데이터 ----------
create table if not exists public.portal_notices (
  id         text primary key,
  data       jsonb not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.portal_orders (
  id         text primary key,
  order_date text,
  data       jsonb not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.portal_cash_logs (
  id         text primary key,
  log_date   text,
  data       jsonb not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.portal_vendors (
  id         text primary key,
  name       text,
  phone      text,
  updated_at timestamptz not null default now()
);

-- ---------- 3. 인증 보조 테이블 ----------
create table if not exists public.portal_devices (
  uid        uuid primary key,
  label      text,
  created_at timestamptz not null default now(),
  last_seen  timestamptz not null default now(),
  expires_at timestamptz not null
);

create table if not exists public.portal_auth_attempts (
  id   bigserial primary key,
  kind text not null,
  ok   boolean not null,
  at   timestamptz not null default now()
);

-- ---------- 4. 권한 확인 헬퍼 ----------
create or replace function public.portal_authorized()
returns boolean
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select exists (
    select 1
      from public.portal_devices d
     where d.uid = auth.uid()
       and d.expires_at > now()
  );
$$;

-- ---------- 5. PIN 검증 RPC ----------
create or replace function public.verify_portal_session(p_pin text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions, pg_temp
as $$
declare
  v_uid   uuid := auth.uid();
  v_cfg   public.portal_config%rowtype;
  v_fails int;
  v_ok    boolean;
begin
  if v_uid is null then
    return jsonb_build_object('ok', false, 'error', 'no_session');
  end if;

  select count(*) into v_fails
    from public.portal_auth_attempts a
   where a.kind = 'pin' and a.ok = false and a.at > now() - interval '10 minutes';
  if v_fails >= 15 then
    return jsonb_build_object('ok', false, 'error', 'too_many');
  end if;

  select * into v_cfg from public.portal_config where id = 'default';
  if v_cfg.id is null then
    return jsonb_build_object('ok', false, 'error', 'no_config');
  end if;

  v_ok := (extensions.crypt(coalesce(p_pin, ''), v_cfg.portal_pin_hash) = v_cfg.portal_pin_hash);
  insert into public.portal_auth_attempts(kind, ok) values ('pin', v_ok);
  delete from public.portal_auth_attempts where at < now() - interval '2 days';

  if not v_ok then
    return jsonb_build_object('ok', false);
  end if;

  insert into public.portal_devices(uid, expires_at, last_seen)
  values (v_uid, now() + interval '30 days', now())
  on conflict (uid) do update
     set expires_at = now() + interval '30 days',
         last_seen  = now();

  return jsonb_build_object('ok', true,
                            'store_name', v_cfg.store_name,
                            'ntfy_topic', v_cfg.ntfy_topic);
end;
$$;

create or replace function public.portal_status()
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_uid uuid := auth.uid();
  v_cfg public.portal_config%rowtype;
begin
  if v_uid is null then
    return jsonb_build_object('ok', false, 'error', 'no_session');
  end if;
  if not public.portal_authorized() then
    return jsonb_build_object('ok', false);
  end if;

  update public.portal_devices set last_seen = now() where uid = v_uid;
  select * into v_cfg from public.portal_config where id = 'default';

  return jsonb_build_object('ok', true,
                            'store_name', v_cfg.store_name,
                            'ntfy_topic', v_cfg.ntfy_topic);
end;
$$;

create or replace function public.verify_admin_pin(p_admin_pin text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions, pg_temp
as $$
declare
  v_cfg   public.portal_config%rowtype;
  v_fails int;
  v_ok    boolean;
begin
  if not public.portal_authorized() then
    return jsonb_build_object('ok', false, 'error', 'unauthorized');
  end if;

  select count(*) into v_fails
    from public.portal_auth_attempts a
   where a.kind = 'admin' and a.ok = false and a.at > now() - interval '10 minutes';
  if v_fails >= 10 then
    return jsonb_build_object('ok', false, 'error', 'too_many');
  end if;

  select * into v_cfg from public.portal_config where id = 'default';
  v_ok := (extensions.crypt(coalesce(p_admin_pin, ''), v_cfg.admin_pin_hash) = v_cfg.admin_pin_hash);
  insert into public.portal_auth_attempts(kind, ok) values ('admin', v_ok);

  return jsonb_build_object('ok', v_ok);
end;
$$;

create or replace function public.update_portal_pins(
  p_current_admin_pin text,
  p_new_portal_pin   text,
  p_new_admin_pin    text
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions, pg_temp
as $$
declare
  v_cfg      public.portal_config%rowtype;
  v_ok       boolean;
  v_new_p    text := nullif(trim(coalesce(p_new_portal_pin, '')), '');
  v_new_a    text := nullif(trim(coalesce(p_new_admin_pin, '')), '');
begin
  if not public.portal_authorized() then
    return jsonb_build_object('ok', false, 'error', 'unauthorized');
  end if;

  select * into v_cfg from public.portal_config where id = 'default';
  v_ok := (extensions.crypt(coalesce(p_current_admin_pin, ''), v_cfg.admin_pin_hash) = v_cfg.admin_pin_hash);
  insert into public.portal_auth_attempts(kind, ok) values ('admin', v_ok);
  if not v_ok then
    return jsonb_build_object('ok', false, 'error', 'bad_admin_pin');
  end if;

  if v_new_p is not null and v_new_p !~ '^[0-9]{4}$' then
    return jsonb_build_object('ok', false, 'error', 'bad_portal_pin');
  end if;
  if v_new_a is not null and v_new_a !~ '^[0-9]{4}$' then
    return jsonb_build_object('ok', false, 'error', 'bad_admin_pin_format');
  end if;
  if v_new_p is null and v_new_a is null then
    return jsonb_build_object('ok', false, 'error', 'nothing_to_change');
  end if;

  update public.portal_config
     set portal_pin_hash = case when v_new_p is null then portal_pin_hash
                                else extensions.crypt(v_new_p, extensions.gen_salt('bf', 10)) end,
         admin_pin_hash  = case when v_new_a is null then admin_pin_hash
                                else extensions.crypt(v_new_a, extensions.gen_salt('bf', 10)) end,
         updated_at      = now()
   where id = 'default';

  return jsonb_build_object('ok', true,
                            'portal_changed', v_new_p is not null,
                            'admin_changed',  v_new_a is not null);
end;
$$;

create or replace function public.revoke_portal_device()
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
begin
  if auth.uid() is null then
    return jsonb_build_object('ok', false, 'error', 'no_session');
  end if;
  update public.portal_devices set expires_at = now() where uid = auth.uid();
  return jsonb_build_object('ok', true);
end;
$$;

-- 빈 DB 1회 시드(기기끼리 중복 시드 방지용 · 포털 인증 필요)
create or replace function public.portal_seed(p_payload jsonb)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_empty boolean;
begin
  if not public.portal_authorized() then
    return jsonb_build_object('ok', false, 'error', 'unauthorized');
  end if;

  select (not exists (select 1 from public.portal_notices)
          and not exists (select 1 from public.portal_orders)
          and not exists (select 1 from public.portal_cash_logs))
    into v_empty;
  if not v_empty then
    return jsonb_build_object('ok', false, 'error', 'not_empty');
  end if;

  insert into public.portal_notices (id, data)
  select key, value from jsonb_each(coalesce(p_payload -> 'notices', '{}'::jsonb))
  on conflict (id) do nothing;

  insert into public.portal_orders (id, order_date, data)
  select key,
         to_char(to_timestamp(((value ->> 'createdAt')::bigint) / 1000), 'YYYY-MM-DD'),
         value
    from jsonb_each(coalesce(p_payload -> 'orders', '{}'::jsonb))
  on conflict (id) do nothing;

  insert into public.portal_cash_logs (id, log_date, data)
  select key,
         to_char(to_timestamp(((value ->> 'at')::bigint) / 1000), 'YYYY-MM-DD'),
         value
    from jsonb_each(coalesce(p_payload -> 'cash', '{}'::jsonb))
  on conflict (id) do nothing;

  insert into public.portal_vendors (id, name)
  select key, value from jsonb_each_text(coalesce(p_payload -> 'vendors', '{}'::jsonb))
  on conflict (id) do nothing;

  return jsonb_build_object('ok', true);
end;
$$;

-- ---------- 6. RLS ----------
alter table public.portal_config        enable row level security;
alter table public.portal_devices       enable row level security;
alter table public.portal_auth_attempts enable row level security;
alter table public.portal_notices       enable row level security;
alter table public.portal_orders        enable row level security;
alter table public.portal_cash_logs     enable row level security;
alter table public.portal_vendors       enable row level security;

alter table public.portal_config        force row level security;
alter table public.portal_devices       force row level security;
alter table public.portal_auth_attempts force row level security;

drop policy if exists portal_notices_authed on public.portal_notices;
create policy portal_notices_authed on public.portal_notices
  for all to authenticated
  using (public.portal_authorized())
  with check (public.portal_authorized());

drop policy if exists portal_orders_authed on public.portal_orders;
create policy portal_orders_authed on public.portal_orders
  for all to authenticated
  using (public.portal_authorized())
  with check (public.portal_authorized());

drop policy if exists portal_cash_logs_authed on public.portal_cash_logs;
create policy portal_cash_logs_authed on public.portal_cash_logs
  for all to authenticated
  using (public.portal_authorized())
  with check (public.portal_authorized());

drop policy if exists portal_vendors_authed on public.portal_vendors;
create policy portal_vendors_authed on public.portal_vendors
  for all to authenticated
  using (public.portal_authorized())
  with check (public.portal_authorized());

-- ---------- 7. 권한(GRANT) ----------
revoke all on public.portal_config        from anon, authenticated;
revoke all on public.portal_devices       from anon, authenticated;
revoke all on public.portal_auth_attempts from anon, authenticated;

grant select, insert, update, delete on public.portal_notices   to authenticated;
grant select, insert, update, delete on public.portal_orders    to authenticated;
grant select, insert, update, delete on public.portal_cash_logs to authenticated;
grant select, insert, update, delete on public.portal_vendors   to authenticated;

revoke all on function public.portal_authorized()                          from public, anon;
revoke all on function public.verify_portal_session(text)                  from public, anon;
revoke all on function public.portal_status()                              from public, anon;
revoke all on function public.verify_admin_pin(text)                       from public, anon;
revoke all on function public.update_portal_pins(text, text, text)         from public, anon;
revoke all on function public.revoke_portal_device()                       from public, anon;
revoke all on function public.portal_seed(jsonb)                           from public, anon;

grant execute on function public.portal_authorized()                  to authenticated;
grant execute on function public.verify_portal_session(text)          to authenticated;
grant execute on function public.portal_status()                      to authenticated;
grant execute on function public.verify_admin_pin(text)               to authenticated;
grant execute on function public.update_portal_pins(text, text, text) to authenticated;
grant execute on function public.revoke_portal_device()               to authenticated;
grant execute on function public.portal_seed(jsonb)                   to authenticated;

-- ---------- 8. Realtime ----------
alter table public.portal_notices   replica identity full;
alter table public.portal_orders    replica identity full;
alter table public.portal_cash_logs replica identity full;
alter table public.portal_vendors   replica identity full;

do $$ begin
  alter publication supabase_realtime add table public.portal_notices;
exception when others then null; end $$;
do $$ begin
  alter publication supabase_realtime add table public.portal_orders;
exception when others then null; end $$;
do $$ begin
  alter publication supabase_realtime add table public.portal_cash_logs;
exception when others then null; end $$;
do $$ begin
  alter publication supabase_realtime add table public.portal_vendors;
exception when others then null; end $$;

-- ---------- 9. 확인 ----------
select 'config' as t, count(*) as n from public.portal_config
union all select 'notices', count(*) from public.portal_notices
union all select 'orders', count(*) from public.portal_orders
union all select 'vendors', count(*) from public.portal_vendors
union all select 'devices', count(*) from public.portal_devices;
