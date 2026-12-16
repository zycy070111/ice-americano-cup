-- 冰美式杯：账号绑定报名（在 Supabase SQL Editor 运行，可重复运行）
-- 登录用户认领一条游客报名（owner_id 为空、游戏ID相同）：
-- 仅当本人还没有绑定行时才认领，避免一人绑多条；已绑定的行不能被抢。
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
