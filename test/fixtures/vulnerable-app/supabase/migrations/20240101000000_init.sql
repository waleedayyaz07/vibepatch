create table public.profiles (
  id uuid primary key references auth.users(id),
  email text,
  role text default 'user'
);
alter table public.profiles enable row level security;
create policy "profiles open" on public.profiles for all using (true) with check (true);

create table public.notes (
  id uuid primary key default gen_random_uuid(),
  user_id uuid references auth.users(id),
  body text
);

create table public.orders (
  id uuid primary key default gen_random_uuid(),
  user_id uuid references auth.users(id),
  total_cents int
);
alter table public.orders enable row level security;
create policy "orders for logged in" on public.orders for select to authenticated using (auth.role() = 'authenticated');

create view public.order_totals as select user_id, sum(total_cents) from public.orders group by user_id;

create function public.grant_admin(target uuid) returns void language plpgsql security definer as $$
begin
  update public.profiles set role = 'admin' where id = target;
end;
$$;

insert into storage.buckets (id, name, public) values ('invoices', 'invoices', true);
