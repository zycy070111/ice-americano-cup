-- 冰美式杯：管理员注销账号（在 Supabase SQL Editor 运行，可重复运行）
-- 管理员（public.admins 中的用户）可在官网：
--   1) 查看全部注册账号（邮箱、注册时间、是否已报名）——仅管理员能调用，普通用户/访客拿不到邮箱；
--   2) 注销某个选手的账号：同时删报名行（public.players）和登录账号（auth.users，级联删会话/身份）。
-- 安全边界：非管理员调用直接报错；不能注销自己；不能注销其他管理员账号
-- （要删管理员，先在 SQL 里从 public.admins 移除他，再注销）。
-- 注销后该邮箱可重新注册。前端只用 publishable key + 登录态调用，不需要 service_role key。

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
