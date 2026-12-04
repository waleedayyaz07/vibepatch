create table public.notes (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id),
  body text
);
alter table public.notes enable row level security;
create policy "own select" on public.notes for select to authenticated using ((select auth.uid()) = user_id);
create policy "own insert" on public.notes for insert to authenticated with check ((select auth.uid()) = user_id);
create policy "own update" on public.notes for update to authenticated using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);
create policy "own delete" on public.notes for delete to authenticated using ((select auth.uid()) = user_id);

create table public.posts (
  id uuid primary key default gen_random_uuid(),
  title text
);
alter table public.posts enable row level security;
create policy "public read posts" on public.posts for select using (true);

create view public.note_counts with (security_invoker = true) as select user_id, count(*) from public.notes group by user_id;
