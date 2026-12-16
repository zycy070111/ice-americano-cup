-- 冰美式杯：锁定「lht是区」这一条报名信息（在 Supabase SQL Editor 运行，可重复运行）
-- 只有超级管理员（主办人 zz，3258916636@qq.com）能修改/删除这一条；
-- 其他管理员和选手本人都改不了、删不了、注销不了。其他选手的权限完全不变。
-- 前端已同步隐藏编辑/删除按钮，这里是服务端 RLS + RPC 拦截，绕过前端也改不了。

-- 超级管理员判断（按登录邮箱；与 super-admin-migration.sql 一致）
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

-- 锁定条目识别：按行 id 锁（改了游戏ID也还是锁的），同时按游戏ID锁（删了重建同ID也锁）
create or replace function public.is_locked_player(p_id uuid, p_game_id text)
returns boolean
language sql immutable as $$
  select p_id = '4fc25e68-cea0-44a0-9add-3f2510ab9a73'::uuid
      or lower(trim(coalesce(p_game_id, ''))) = lower('lht是区');
$$;
revoke all on function public.is_locked_player(uuid, text) from public;
grant execute on function public.is_locked_player(uuid, text) to anon, authenticated;

alter table public.players enable row level security;

-- 读取不变：所有人可看名单
drop policy if exists "players public read" on public.players;
create policy "players public read" on public.players
  for select using (true);

-- 新增：正常报名不变；但非超级管理员不能新建锁定条目（同游戏ID）
drop policy if exists "players insert own" on public.players;
create policy "players insert own" on public.players
  for insert to authenticated
  with check (
    (owner_id = auth.uid() or public.is_admin())
    and (not public.is_locked_player(id, game_id) or public.is_super_admin())
  );

drop policy if exists "players guest insert" on public.players;
create policy "players guest insert" on public.players
  for insert to anon
  with check (
    owner_id is null
    and not public.is_locked_player(id, game_id)
    and char_length(game_id) between 1 and 30
    and platform in ('手机','PC')
    and (tier is null or tier in ('S','A','B','C'))
    and (rank is null or char_length(rank) <= 30)
    and (loadout is null or char_length(loadout) <= 60)
    and (motto is null or char_length(motto) <= 120)
  );

-- 修改：锁定条目只有超级管理员能改；其他条目照旧（本人或管理员）
-- using 看旧行、with check 看新行，两边都拦，防止把普通条目改成锁定ID/游戏ID
drop policy if exists "players update own or admin" on public.players;
create policy "players update own or admin" on public.players
  for update to authenticated
  using (
    case when public.is_locked_player(id, game_id)
         then public.is_super_admin()
         else (owner_id = auth.uid() or public.is_admin())
    end
  )
  with check (
    case when public.is_locked_player(id, game_id)
         then public.is_super_admin()
         else (owner_id = auth.uid() or public.is_admin())
    end
  );

-- 删除报名：锁定条目只有超级管理员能删；其他条目照旧（管理员）
drop policy if exists "players delete admin" on public.players;
create policy "players delete admin" on public.players
  for delete to authenticated
  using (
    case when public.is_locked_player(id, game_id)
         then public.is_super_admin()
         else public.is_admin()
    end
  );

-- 认领绑定：锁定条目不能被认领改绑（超级管理员除外）；其他照旧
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
  if public.is_locked_player(null, p_game_id) and not public.is_super_admin() then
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

-- 注销账号（security definer 绕过 RLS，必须在这里拦）：
-- 锁定条目的账号只有超级管理员能注销；其他账号照旧（管理员，不能删自己/其他管理员）
create or replace function public.admin_delete_account(p_user_id uuid)
returns jsonb
language plpgsql security definer set search_path = public as $$
declare
  v_game_id text;
  v_player_id uuid;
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

  select id, game_id into v_player_id, v_game_id
    from public.players where owner_id = p_user_id;
  if v_player_id is not null
     and public.is_locked_player(v_player_id, v_game_id)
     and not public.is_super_admin() then
    raise exception '这条报名信息已锁定，只有主办人能改/删';
  end if;

  delete from public.players where owner_id = p_user_id;
  delete from public.admins where user_id = p_user_id;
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
  if public.is_locked_player(p_player_id, v_game_id)
     and not public.is_super_admin() then
    raise exception '这条报名信息已锁定，只有主办人能改/删';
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
