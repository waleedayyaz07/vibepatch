-- VibePatch verify test schema. Paste into the SQL Editor of a THROWAWAY Supabase project you own.
-- Three tables: two deliberately unsafe, one safe control. Contains no real data.

-- 1) RLS off entirely: anyone with the public anon key can read and write.
create table public.demo_rls_off (
  id uuid primary key default gen_random_uuid(),
  user_id uuid,
  email text,
  note text
);
alter table public.demo_rls_off disable row level security;

-- 2) RLS on, but the policy lets everyone do everything.
create table public.demo_open_policy (
  id uuid primary key default gen_random_uuid(),
  user_id uuid,
  email text,
  note text
);
alter table public.demo_open_policy enable row level security;
create policy "allow all" on public.demo_open_policy for all using (true) with check (true);

-- 3) Safe control: only the owner can touch their rows. verify should NOT flag this one.
create table public.demo_safe (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null default auth.uid(),
  note text
);
alter table public.demo_safe enable row level security;
create policy "owner only" on public.demo_safe for all to authenticated
  using (user_id = auth.uid()) with check (user_id = auth.uid());

grant select, insert, update, delete on public.demo_rls_off, public.demo_open_policy to anon, authenticated;
grant select, insert, update, delete on public.demo_safe to authenticated;

insert into public.demo_rls_off (email, note) values ('demo@example.com', 'fake row');
insert into public.demo_open_policy (email, note) values ('demo2@example.com', 'fake row');
