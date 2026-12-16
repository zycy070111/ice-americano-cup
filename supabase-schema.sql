-- 冰美式杯：Supabase 表与 RLS（在 SQL Editor 运行，可重复运行）
create extension if not exists pgcrypto;

create table if not exists public.admins (
  user_id uuid primary key
);
create table if not exists public.players (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid unique  -- 游客报名为空 references auth.users(id) on delete cascade,
  game_id text not null check (char_length(game_id) between 1 and 30),
  platform text not null check (platform in ('手机','PC')),
  rank text,
  tier text check (tier in ('S','A','B')),
  loadout text,
  motto text,
  created_at timestamptz default now(),
  updated_at timestamptz default now()
);
alter table public.players alter column owner_id drop not null;  -- 已有库兼容游客报名
alter table public.admins enable row level security;
alter table public.players enable row level security;

create or replace function public.is_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.admins where user_id = auth.uid());
$$;
revoke all on function public.is_admin() from public;
grant execute on function public.is_admin() to anon, authenticated;

-- 前端角色权限（RLS 仍逐行把关）
grant select on public.players to anon, authenticated;
grant insert, update, delete on public.players to authenticated;
grant insert on public.players to anon;  -- 游客免注册报名，仅 insert
-- admins 表不开放前端读写，仅控制台/SQL 维护

drop policy if exists "players public read" on public.players;
create policy "players public read" on public.players
  for select using (true);

drop policy if exists "players insert own" on public.players;
create policy "players insert own" on public.players
  for insert to authenticated
  with check (owner_id = auth.uid() or public.is_admin());

drop policy if exists "players guest insert" on public.players;
create policy "players guest insert" on public.players
  for insert to anon
  with check (
    owner_id is null
    and char_length(game_id) between 1 and 30
    and platform in ('手机','PC')
    and (tier is null or tier in ('S','A','B'))
    and (rank is null or char_length(rank) <= 30)
    and (loadout is null or char_length(loadout) <= 60)
    and (motto is null or char_length(motto) <= 120)
  );

drop policy if exists "players update own or admin" on public.players;
create policy "players update own or admin" on public.players
  for update to authenticated
  using (owner_id = auth.uid() or public.is_admin())
  with check (owner_id = auth.uid() or public.is_admin());

drop policy if exists "players delete admin" on public.players;
create policy "players delete admin" on public.players
  for delete to authenticated using (public.is_admin());

-- 账号绑定：登录用户认领同游戏ID的游客报名（owner_id 为空），本人已有绑定行则不认领
create or replace function public.claim_player(p_game_id text)
returns boolean
language plpgsql security definer set search_path = public as $$
declare
  v_uid uuid := auth.uid();
  v_rows int;
begin
  if v_uid is null then
    return false;
  end if;
  if exists (select 1 from public.players where owner_id = v_uid) then
    return false;
  end if;
  update public.players
     set owner_id = v_uid, updated_at = now()
   where owner_id is null
     and lower(trim(game_id)) = lower(trim(p_game_id));
  get diagnostics v_rows = row_count;
  return v_rows = 1;
end;
$$;
revoke all on function public.claim_player(text) from public;
grant execute on function public.claim_player(text) to authenticated;

-- 管理员设置（zz 先用邮箱在官网登录一次，再在 Authentication > Users 找到自己的 user_id，
-- 取消下面注释替换后单独运行；不要把邮箱/密码写进前端）：
-- insert into public.admins (user_id) values ('替换成zz的user_id') on conflict do nothing;
