-- 冰美式杯：设备指纹防重复注册/重复报名（在 Supabase SQL Editor 运行，可重复运行）
--
-- 背景：邮箱没验证、能随便填，注销账号后换个邮箱就能再注册。
-- 前端注册/登录时计算设备指纹（浏览器特征哈希：UA/平台/语言/时区/屏幕/
-- 硬件并发/Canvas/WebGL 等）+ 本地持久 device_id，记录到本表。
--
-- 规则：
--   1) 被封的指纹/device_id：注册被拦（前端预检 + auth.users 触发器兜底），
--      登录后会被踢下线，报名被拦（players 触发器兜底）。
--   2) 同一指纹已有其他账号报名：新账号不能再报名（前端提示 + 触发器兜底），
--      管理员可在账号管理里「放行此设备」（家人共用一台手机时用）。
--   3) 同一指纹多个账号：管理员账号列表里标「同设备多账号」警告，
--      可见指纹短码，可封设备/解封/放行。注销账号后指纹记录保留
--      （user_id 置空、邮箱快照保留），换邮箱再注册仍会被认出。
--   4) 超级管理员（主办人）的设备不能被封，防止把自己锁在门外。
--
-- 局限（说清楚）：指纹是概率识别，不是机器码。换浏览器/换手机/清数据
-- 可能变样；同型号手机特征相近也可能撞。所以只做「标记 + 封禁后拦截」，
-- 不凭指纹自动删号，最终判断在管理员。
--
-- 前端只用 publishable key + 登录态调用 RPC，不需要 service_role key。
-- 三张表都开 RLS 且不给 anon/authenticated 直接读写，只能走下面的 RPC。

-- 指纹记录：一个账号在一台设备上一行；账号注销后行保留（user_id 置空）
create table if not exists public.device_fingerprints (
  id uuid primary key default gen_random_uuid(),
  user_id uuid references auth.users(id) on delete set null,
  email text,
  fingerprint text not null,
  device_id text,
  ua text,
  platform text,
  screen text,
  first_seen timestamptz not null default now(),
  last_seen timestamptz not null default now(),
  seen_count int not null default 1,
  unique (user_id, fingerprint)
);
create index if not exists device_fingerprints_fp_idx on public.device_fingerprints (fingerprint);
create index if not exists device_fingerprints_dev_idx on public.device_fingerprints (device_id);

-- 已封设备：指纹或 device_id 命中任一即封
create table if not exists public.banned_devices (
  id uuid primary key default gen_random_uuid(),
  fingerprint text,
  device_id text,
  reason text,
  email text,
  game_id text,
  banned_by uuid,
  banned_at timestamptz not null default now()
);
create unique index if not exists banned_devices_fp_uidx
  on public.banned_devices (fingerprint) where fingerprint is not null;
create unique index if not exists banned_devices_dev_uidx
  on public.banned_devices (device_id) where device_id is not null;

-- 放行设备：同设备多账号也允许报名（家人共用手机等）
create table if not exists public.device_whitelist (
  id uuid primary key default gen_random_uuid(),
  fingerprint text,
  device_id text,
  created_by uuid,
  created_at timestamptz not null default now()
);
create unique index if not exists device_whitelist_fp_uidx
  on public.device_whitelist (fingerprint) where fingerprint is not null;
create unique index if not exists device_whitelist_dev_uidx
  on public.device_whitelist (device_id) where device_id is not null;

alter table public.device_fingerprints enable row level security;
alter table public.banned_devices enable row level security;
alter table public.device_whitelist enable row level security;
revoke all on public.device_fingerprints, public.banned_devices, public.device_whitelist
  from public, anon, authenticated;

create or replace function public.is_device_banned(p_fingerprint text, p_device_id text)
returns boolean
language sql stable security definer set search_path = public as $$
  select exists (
    select 1 from public.banned_devices b
     where (p_fingerprint is not null and b.fingerprint = p_fingerprint)
        or (p_device_id is not null and b.device_id = p_device_id)
  );
$$;
revoke all on function public.is_device_banned(text, text) from public;
grant execute on function public.is_device_banned(text, text) to anon, authenticated;

create or replace function public.is_device_whitelisted(p_fingerprint text, p_device_id text)
returns boolean
language sql stable security definer set search_path = public as $$
  select exists (
    select 1 from public.device_whitelist w
     where (p_fingerprint is not null and w.fingerprint = p_fingerprint)
        or (p_device_id is not null and w.device_id = p_device_id)
  );
$$;
revoke all on function public.is_device_whitelisted(text, text) from public;
grant execute on function public.is_device_whitelisted(text, text) to anon, authenticated;

-- 注册前预检（前端用，给友好提示；真正的兜底是下面 auth.users 触发器）
create or replace function public.check_device_banned(p_fingerprint text, p_device_id text default null)
returns boolean
language sql stable security definer set search_path = public as $$
  select public.is_device_banned(p_fingerprint, p_device_id);
$$;
revoke all on function public.check_device_banned(text, text) from public;
grant execute on function public.check_device_banned(text, text) to anon, authenticated;

-- 登录/报名时记录指纹，返回封禁/同设备多账号状态
create or replace function public.record_device(
  p_fingerprint text,
  p_device_id text default null,
  p_ua text default null,
  p_platform text default null,
  p_screen text default null
)
returns jsonb
language plpgsql security definer set search_path = public as $$
declare
  v_uid uuid := auth.uid();
  v_email text;
  v_dup_accounts int;
  v_dup_players int;
begin
  if v_uid is null then
    raise exception '请先登录';
  end if;
  if p_fingerprint is null or char_length(p_fingerprint) < 8 or char_length(p_fingerprint) > 128 then
    raise exception '设备指纹无效';
  end if;
  if public.is_device_banned(p_fingerprint, p_device_id) then
    return jsonb_build_object('ok', false, 'banned', true,
      'duplicate_accounts', 0, 'duplicate_players', 0, 'whitelisted', false);
  end if;

  select email::text into v_email from auth.users where id = v_uid;

  insert into public.device_fingerprints
    (user_id, email, fingerprint, device_id, ua, platform, screen)
  values
    (v_uid, v_email, p_fingerprint, nullif(p_device_id, ''),
     left(p_ua, 300), left(p_platform, 80), left(p_screen, 80))
  on conflict (user_id, fingerprint) do update
    set last_seen = now(),
        seen_count = public.device_fingerprints.seen_count + 1,
        email = excluded.email,
        device_id = coalesce(excluded.device_id, public.device_fingerprints.device_id),
        ua = coalesce(excluded.ua, public.device_fingerprints.ua),
        platform = coalesce(excluded.platform, public.device_fingerprints.platform),
        screen = coalesce(excluded.screen, public.device_fingerprints.screen);

  -- 同指纹的其他账号数（含已注销的：按邮箱快照算，换邮箱再注册也认得出）
  select count(distinct coalesce(df.user_id::text, df.email))
    into v_dup_accounts
    from public.device_fingerprints df
   where df.fingerprint = p_fingerprint
     and coalesce(df.user_id::text, df.email) is distinct from coalesce(v_uid::text, v_email)
     and (df.user_id is null or df.user_id <> v_uid);

  -- 同指纹已有其他账号报名数
  select count(*)
    into v_dup_players
    from public.device_fingerprints df
    join public.players p on p.owner_id = df.user_id
   where df.fingerprint = p_fingerprint
     and df.user_id is not null
     and df.user_id <> v_uid;

  return jsonb_build_object('ok', true, 'banned', false,
    'duplicate_accounts', coalesce(v_dup_accounts, 0),
    'duplicate_players', coalesce(v_dup_players, 0),
    'whitelisted', public.is_device_whitelisted(p_fingerprint, p_device_id));
end;
$$;
revoke all on function public.record_device(text, text, text, text, text) from public;
grant execute on function public.record_device(text, text, text, text, text) to authenticated;

-- 注册兜底：前端把指纹放进 signup 的 user_metadata，这里检查封禁并记录
create or replace function public.handle_new_user_device()
returns trigger
language plpgsql security definer set search_path = public as $$
declare
  v_fp text := nullif(new.raw_user_meta_data->>'device_fingerprint', '');
  v_dev text := nullif(new.raw_user_meta_data->>'device_id', '');
begin
  if v_fp is not null and public.is_device_banned(v_fp, v_dev) then
    raise exception '这台设备已被封禁，不能重复注册';
  end if;
  if v_fp is not null then
    insert into public.device_fingerprints
      (user_id, email, fingerprint, device_id, platform, screen)
    values
      (new.id, new.email::text, v_fp, v_dev,
       left(new.raw_user_meta_data->>'device_platform', 80),
       left(new.raw_user_meta_data->>'device_screen', 80))
    on conflict (user_id, fingerprint) do nothing;
  end if;
  return new;
end;
$$;
drop trigger if exists on_auth_user_created_device on auth.users;
create trigger on_auth_user_created_device
  after insert on auth.users
  for each row execute function public.handle_new_user_device();

-- 报名兜底：被封设备不能报名；同设备已有其他账号报名且未放行，不能重复报名
-- （管理员代报名、游客报名、已报名账号改自己的信息不受影响）
create or replace function public.check_player_device()
returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if new.owner_id is null or public.is_admin() then
    return new;
  end if;
  if exists (select 1 from public.players where owner_id = new.owner_id) then
    return new;  -- 已报名账号保存/更新自己的信息
  end if;
  if exists (
    select 1 from public.device_fingerprints df
     where df.user_id = new.owner_id
       and public.is_device_banned(df.fingerprint, df.device_id)
  ) then
    raise exception '这台设备已被封禁，不能报名';
  end if;
  if exists (
    select 1
      from public.device_fingerprints mine
      join public.device_fingerprints other
        on other.fingerprint = mine.fingerprint
      join public.players p on p.owner_id = other.user_id
     where mine.user_id = new.owner_id
       and other.user_id is not null
       and other.user_id <> new.owner_id
       and not public.is_device_whitelisted(mine.fingerprint, mine.device_id)
  ) then
    raise exception '这台设备已有其他账号报名，不能重复报名；如是家人共用设备，请联系管理员放行';
  end if;
  return new;
end;
$$;
drop trigger if exists players_device_check on public.players;
create trigger players_device_check
  before insert on public.players
  for each row execute function public.check_player_device();

-- 管理员账号列表：带最近设备指纹、同设备账号数、封禁/放行状态
-- （返回列变了，必须先 drop；前端对旧版字段缺失做了兼容）
drop function if exists public.admin_list_accounts();
create function public.admin_list_accounts()
returns table (
  user_id uuid,
  email text,
  created_at timestamptz,
  game_id text,
  is_admin boolean,
  fingerprint text,
  device_id text,
  duplicate_accounts int,
  is_banned boolean,
  is_whitelisted boolean
)
language plpgsql stable security definer set search_path = public as $$
begin
  if not public.is_admin() then
    raise exception '只有管理员能查看账号列表';
  end if;
  return query
    select u.id,
           u.email::text,
           u.created_at,
           p.game_id,
           exists (select 1 from public.admins a where a.user_id = u.id),
           d.fingerprint,
           d.device_id,
           case when d.fingerprint is null then 0 else (
             select count(distinct coalesce(df.user_id::text, df.email))::int
               from public.device_fingerprints df
              where df.fingerprint = d.fingerprint
                and (df.user_id is null or df.user_id <> u.id)
           ) end,
           public.is_device_banned(d.fingerprint, d.device_id),
           public.is_device_whitelisted(d.fingerprint, d.device_id)
      from auth.users u
      left join public.players p on p.owner_id = u.id
      left join lateral (
        select df.fingerprint, df.device_id
          from public.device_fingerprints df
         where df.user_id = u.id
         order by df.last_seen desc
         limit 1
      ) d on true
     order by u.created_at asc;
end;
$$;
revoke all on function public.admin_list_accounts() from public;
grant execute on function public.admin_list_accounts() to authenticated;

-- 管理员封设备（不能封超级管理员的设备）
create or replace function public.admin_ban_device(
  p_fingerprint text default null,
  p_device_id text default null,
  p_reason text default null
)
returns jsonb
language plpgsql security definer set search_path = public as $$
declare
  v_email text;
  v_game_id text;
begin
  if not public.is_admin() then
    raise exception '只有管理员能封设备';
  end if;
  if nullif(p_fingerprint, '') is null and nullif(p_device_id, '') is null then
    raise exception '缺少设备指纹';
  end if;
  if exists (
    select 1 from public.device_fingerprints df
     where (df.fingerprint = p_fingerprint or df.device_id = p_device_id)
       and lower(coalesce(df.email, '')) = '3258916636@qq.com'
  ) then
    raise exception '不能封超级管理员的设备';
  end if;

  select df.email, p.game_id into v_email, v_game_id
    from public.device_fingerprints df
    left join public.players p on p.owner_id = df.user_id
   where df.fingerprint = p_fingerprint or df.device_id = p_device_id
   order by df.last_seen desc
   limit 1;

  insert into public.banned_devices (fingerprint, device_id, reason, email, game_id, banned_by)
  values (nullif(p_fingerprint, ''), nullif(p_device_id, ''), left(p_reason, 200),
          v_email, v_game_id, auth.uid())
  on conflict do nothing;

  return jsonb_build_object('ok', true, 'email', v_email, 'game_id', v_game_id);
end;
$$;
revoke all on function public.admin_ban_device(text, text, text) from public;
grant execute on function public.admin_ban_device(text, text, text) to authenticated;

create or replace function public.admin_unban_device(
  p_fingerprint text default null,
  p_device_id text default null
)
returns jsonb
language plpgsql security definer set search_path = public as $$
declare
  v_rows int;
begin
  if not public.is_admin() then
    raise exception '只有管理员能解封设备';
  end if;
  delete from public.banned_devices
   where (nullif(p_fingerprint, '') is not null and fingerprint = p_fingerprint)
      or (nullif(p_device_id, '') is not null and device_id = p_device_id);
  get diagnostics v_rows = row_count;
  return jsonb_build_object('ok', true, 'removed', v_rows);
end;
$$;
revoke all on function public.admin_unban_device(text, text) from public;
grant execute on function public.admin_unban_device(text, text) to authenticated;

-- 放行/取消放行此设备（同设备多账号也允许报名）
create or replace function public.admin_whitelist_device(
  p_fingerprint text default null,
  p_device_id text default null,
  p_allow boolean default true
)
returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  if not public.is_admin() then
    raise exception '只有管理员能放行设备';
  end if;
  if nullif(p_fingerprint, '') is null and nullif(p_device_id, '') is null then
    raise exception '缺少设备指纹';
  end if;
  if p_allow then
    insert into public.device_whitelist (fingerprint, device_id, created_by)
    values (nullif(p_fingerprint, ''), nullif(p_device_id, ''), auth.uid())
    on conflict do nothing;
  else
    delete from public.device_whitelist
     where (nullif(p_fingerprint, '') is not null and fingerprint = p_fingerprint)
        or (nullif(p_device_id, '') is not null and device_id = p_device_id);
  end if;
  return jsonb_build_object('ok', true, 'whitelisted', p_allow);
end;
$$;
revoke all on function public.admin_whitelist_device(text, text, boolean) from public;
grant execute on function public.admin_whitelist_device(text, text, boolean) to authenticated;

-- 管理员看已封设备列表（账号注销后也能在这里解封）
create or replace function public.admin_list_banned_devices()
returns table (
  fingerprint text,
  device_id text,
  reason text,
  email text,
  game_id text,
  banned_at timestamptz
)
language plpgsql stable security definer set search_path = public as $$
begin
  if not public.is_admin() then
    raise exception '只有管理员能查看已封设备';
  end if;
  return query
    select b.fingerprint, b.device_id, b.reason, b.email, b.game_id, b.banned_at
      from public.banned_devices b
     order by b.banned_at desc;
end;
$$;
revoke all on function public.admin_list_banned_devices() from public;
grant execute on function public.admin_list_banned_devices() to authenticated;

-- 注册前查同设备状态（前端弹窗用）：是否被封/同设备已有账号/已有报名/已放行
create or replace function public.check_device_status(p_fingerprint text, p_device_id text default null)
returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare
  v_dup_accounts int;
  v_dup_players int;
begin
  select count(distinct coalesce(df.user_id::text, df.email))
    into v_dup_accounts
    from public.device_fingerprints df
   where df.fingerprint = p_fingerprint;
  select count(*)
    into v_dup_players
    from public.device_fingerprints df
    join public.players p on p.owner_id = df.user_id
   where df.fingerprint = p_fingerprint;
  return jsonb_build_object(
    'banned', public.is_device_banned(p_fingerprint, p_device_id),
    'duplicate_accounts', coalesce(v_dup_accounts, 0),
    'duplicate_players', coalesce(v_dup_players, 0),
    'whitelisted', public.is_device_whitelisted(p_fingerprint, p_device_id));
end;
$$;
revoke all on function public.check_device_status(text, text) from public;
grant execute on function public.check_device_status(text, text) to anon, authenticated;
