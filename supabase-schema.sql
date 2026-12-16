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


-- 管理员注销账号：查看全部账号 / 注销账号（删报名+删 auth.users，不能删自己/其他管理员）
-- 管理员查看全部注册账号
create or replace function public.admin_list_accounts()
returns table (
  user_id uuid,
  email text,
  created_at timestamptz,
  game_id text,
  is_admin boolean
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
           exists (select 1 from public.admins a where a.user_id = u.id)
      from auth.users u
      left join public.players p on p.owner_id = u.id
     order by u.created_at asc;
end;
$$;
revoke all on function public.admin_list_accounts() from public;
grant execute on function public.admin_list_accounts() to authenticated;

-- 管理员按账号注销：删报名 + 删登录账号
create or replace function public.admin_delete_account(p_user_id uuid)
returns jsonb
language plpgsql security definer set search_path = public as $$
declare
  v_game_id text;
  v_deleted_account int;
begin
  if not public.is_admin() then
    raise exception '只有管理员能注销账号';
  end if;
  if p_user_id is null then
    raise exception '缺少要注销的账号';
  end if;
  if p_user_id = auth.uid() then
    raise exception '不能注销自己的管理员账号';
  end if;
  if exists (select 1 from public.admins where user_id = p_user_id) then
    raise exception '不能注销管理员账号，先在 SQL 里从 admins 表移除他';
  end if;

  select game_id into v_game_id from public.players where owner_id = p_user_id;
  delete from public.players where owner_id = p_user_id;
  delete from public.admins where user_id = p_user_id;  -- 上面已拦截管理员，这里只是兜底清理
  delete from auth.users where id = p_user_id;
  get diagnostics v_deleted_account = row_count;

  return jsonb_build_object(
    'ok', true,
    'deleted_account', v_deleted_account = 1,
    'game_id', v_game_id
  );
end;
$$;
revoke all on function public.admin_delete_account(uuid) from public;
grant execute on function public.admin_delete_account(uuid) to authenticated;

-- 管理员按选手注销：有绑定账号则连账号一起删；游客报名（无账号）只删报名行
create or replace function public.admin_delete_player_account(p_player_id uuid)
returns jsonb
language plpgsql security definer set search_path = public as $$
declare
  v_owner uuid;
  v_game_id text;
begin
  if not public.is_admin() then
    raise exception '只有管理员能注销账号';
  end if;
  select owner_id, game_id into v_owner, v_game_id
    from public.players where id = p_player_id;
  if not found then
    raise exception '这名选手不存在，可能已被删除，刷新名单再看';
  end if;
  if v_owner is null then
    delete from public.players where id = p_player_id;
    return jsonb_build_object('ok', true, 'deleted_account', false, 'game_id', v_game_id);
  end if;
  return public.admin_delete_account(v_owner);
end;
$$;
revoke all on function public.admin_delete_player_account(uuid) from public;
grant execute on function public.admin_delete_player_account(uuid) to authenticated;

-- 管理员设置（zz 先用邮箱在官网登录一次，再在 Authentication > Users 找到自己的 user_id，
-- 取消下面注释替换后单独运行；不要把邮箱/密码写进前端）：
-- insert into public.admins (user_id) values ('替换成zz的user_id') on conflict do nothing;
-- 冰美式杯：超级管理员（在 Supabase SQL Editor 运行，可重复运行）
-- 只有主办人账号 3258916636@qq.com 是超级管理员，权利最高：
--   只有他能把别人设为管理员 / 取消管理员；其他管理员调用直接报错。
-- 服务端按登录账号邮箱判断，前端隐藏按钮只是显示层，绕过前端也改不了。
-- 超级管理员本人不能被取消管理员、不能被注销（注销函数本来就拦截管理员）。

create or replace function public.is_super_admin()
returns boolean
language sql stable security definer set search_path = public as $$
  select exists (
    select 1 from auth.users
     where id = auth.uid()
       and lower(email) = '3258916636@qq.com'
  );
$$;
revoke all on function public.is_super_admin() from public;
grant execute on function public.is_super_admin() to authenticated;

create or replace function public.super_set_admin(p_user_id uuid, p_make_admin boolean)
returns jsonb
language plpgsql security definer set search_path = public as $$
declare
  v_email text;
begin
  if not public.is_super_admin() then
    raise exception '只有超级管理员能设置管理员';
  end if;
  if p_user_id is null then
    raise exception '缺少要设置的账号';
  end if;
  select email into v_email from auth.users where id = p_user_id;
  if v_email is null then
    raise exception '这个账号不存在，刷新后再看';
  end if;
  if lower(v_email) = '3258916636@qq.com' then
    raise exception '超级管理员的权限不能取消';
  end if;
  if p_make_admin then
    insert into public.admins (user_id) values (p_user_id) on conflict do nothing;
  else
    delete from public.admins where user_id = p_user_id;
  end if;
  return jsonb_build_object('ok', true, 'email', v_email, 'is_admin', p_make_admin);
end;
$$;
revoke all on function public.super_set_admin(uuid, boolean) from public;
grant execute on function public.super_set_admin(uuid, boolean) to authenticated;

-- 保证超级管理员本人始终在 admins 表里
insert into public.admins (user_id)
select id from auth.users where lower(email) = '3258916636@qq.com'
on conflict do nothing;

-- ===== 锁定「lht是区」报名信息（只有超级管理员能改，其他选手不变）=====
-- 完整迁移见 lock-lht-player-migration.sql，重建库时在上面全部运行后再运行该文件。
