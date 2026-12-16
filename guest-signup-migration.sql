-- 冰美式杯：游客免注册报名（在 Supabase SQL Editor 运行，可重复运行）
-- 游客只能新增一行（owner_id 为空），不能改/删；管理员与已注册选手权限不变。
alter table public.players alter column owner_id drop not null;

grant insert on public.players to anon;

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
