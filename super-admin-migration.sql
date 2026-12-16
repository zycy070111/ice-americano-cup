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
