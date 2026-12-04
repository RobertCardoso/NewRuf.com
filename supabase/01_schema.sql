-- New Rüf app — database setup (run once in Supabase → SQL Editor → New query → Run)
-- Creates: profiles (users + roles), jobs, knocks (doors), job_photos, a private photo bucket,
-- and the access rules: reps see only their own data, admins see everything.

-- ───────────── helpers ─────────────
create extension if not exists pgcrypto;

create or replace function public.set_updated_at() returns trigger
language plpgsql as $$
begin new.updated_at = now(); return new; end $$;

-- ───────────── profiles (one row per login) ─────────────
create table if not exists public.profiles (
  id          uuid primary key references auth.users(id) on delete cascade,
  email       text unique,
  full_name   text,
  role        text not null default 'rep' check (role in ('admin', 'rep')),
  title       text,               -- e.g. "Senior Sales Rep"
  phone       text,
  since_year  int,
  photo_path  text,               -- path in the rep-photos bucket
  active      boolean not null default true,
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now()
);
create trigger profiles_updated before update on public.profiles
  for each row execute function public.set_updated_at();

-- is the signed-in user an admin? (security definer so it can read profiles under RLS)
create or replace function public.is_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.profiles where id = auth.uid() and role = 'admin' and active)
$$;

-- every new login gets a profile automatically (role = rep until an admin changes it)
create or replace function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles (id, email, full_name)
  values (new.id, new.email, coalesce(new.raw_user_meta_data->>'full_name', split_part(new.email, '@', 1)))
  on conflict (id) do nothing;
  return new;
end $$;
drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users
  for each row execute function public.handle_new_user();

-- ───────────── jobs ─────────────
create sequence if not exists public.job_no_seq start 2001;
create table if not exists public.jobs (
  id          uuid primary key default gen_random_uuid(),
  job_no      text unique not null default ('NR-' || nextval('public.job_no_seq')),
  rep_id      uuid not null references public.profiles(id),
  customer    text,
  address     text,
  city        text,
  lat         double precision,
  lng         double precision,
  market      text not null default 'Residential' check (market in ('Residential', 'Commercial')),
  job_type    text not null default 'Repair'      check (job_type in ('Repair', 'Rebuild')),
  paid_by     text not null default 'Customer'    check (paid_by in ('Customer', 'Insurance')),
  contract    text not null default 'Construction' check (contract in ('Contingency', 'Construction')),
  stage       text not null default 'Sold'
              check (stage in ('Sold', 'Awaiting insurance', 'Scheduled', 'In progress', 'Completed')),
  value       numeric(12,2) not null default 0 check (value >= 0),
  collected   numeric(12,2) not null default 0 check (collected >= 0),
  sale_date   date not null default current_date,
  crew        text,
  notes       text,
  created_by  uuid default auth.uid() references public.profiles(id),
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now()
);
create index if not exists jobs_rep_idx on public.jobs(rep_id);
create index if not exists jobs_sale_date_idx on public.jobs(sale_date);
create trigger jobs_updated before update on public.jobs
  for each row execute function public.set_updated_at();

-- ───────────── knocks (doors) ─────────────
create table if not exists public.knocks (
  id          uuid primary key default gen_random_uuid(),
  rep_id      uuid not null default auth.uid() references public.profiles(id),
  knocked_at  timestamptz not null default now(),
  result      text not null check (result in ('Appointment', 'Not interested', 'No answer', 'Come back')),
  lat         double precision not null,
  lng         double precision not null,
  address     text,
  homeowner   text,
  phone       text,
  appt_at     timestamptz,
  notes       text,
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now()
);
create index if not exists knocks_rep_time_idx on public.knocks(rep_id, knocked_at desc);
create trigger knocks_updated before update on public.knocks
  for each row execute function public.set_updated_at();

-- ───────────── job photos ─────────────
create table if not exists public.job_photos (
  id           uuid primary key default gen_random_uuid(),
  job_id       uuid not null references public.jobs(id) on delete cascade,
  phase        text not null check (phase in ('before', 'process', 'after')),
  storage_path text not null,   -- "<job_id>/<file>.jpg" in the job-photos bucket
  uploaded_by  uuid default auth.uid() references public.profiles(id),
  created_at   timestamptz not null default now()
);
create index if not exists job_photos_job_idx on public.job_photos(job_id);

-- ───────────── access rules (Row Level Security) ─────────────
alter table public.profiles   enable row level security;
alter table public.jobs       enable row level security;
alter table public.knocks     enable row level security;
alter table public.job_photos enable row level security;

-- profiles: everyone signed in can see names/photos of the team (for the rep cards); only admins edit
create policy "profiles read"   on public.profiles for select to authenticated using (true);
create policy "profiles admin"  on public.profiles for all    to authenticated using (public.is_admin()) with check (public.is_admin());

-- jobs: reps see/add/edit their own; admins everything
create policy "jobs read"   on public.jobs for select to authenticated using (public.is_admin() or rep_id = auth.uid());
create policy "jobs insert" on public.jobs for insert to authenticated with check (public.is_admin() or rep_id = auth.uid());
create policy "jobs update" on public.jobs for update to authenticated
  using (public.is_admin() or rep_id = auth.uid()) with check (public.is_admin() or rep_id = auth.uid());
create policy "jobs delete" on public.jobs for delete to authenticated using (public.is_admin());

-- knocks: same pattern
create policy "knocks read"   on public.knocks for select to authenticated using (public.is_admin() or rep_id = auth.uid());
create policy "knocks insert" on public.knocks for insert to authenticated with check (public.is_admin() or rep_id = auth.uid());
create policy "knocks update" on public.knocks for update to authenticated
  using (public.is_admin() or rep_id = auth.uid()) with check (public.is_admin() or rep_id = auth.uid());
create policy "knocks delete" on public.knocks for delete to authenticated using (public.is_admin() or rep_id = auth.uid());

-- photos: whoever can see the job can see/add its photos; delete your own (admins any)
create policy "photos read" on public.job_photos for select to authenticated
  using (exists (select 1 from public.jobs j where j.id = job_id and (public.is_admin() or j.rep_id = auth.uid())));
create policy "photos insert" on public.job_photos for insert to authenticated
  with check (exists (select 1 from public.jobs j where j.id = job_id and (public.is_admin() or j.rep_id = auth.uid())));
create policy "photos delete" on public.job_photos for delete to authenticated
  using (public.is_admin() or uploaded_by = auth.uid());

-- ───────────── storage buckets (private) ─────────────
insert into storage.buckets (id, name, public) values ('job-photos', 'job-photos', false)
  on conflict (id) do nothing;
insert into storage.buckets (id, name, public) values ('rep-photos', 'rep-photos', false)
  on conflict (id) do nothing;

-- job photo files live at "<job_id>/<file>"; access follows the job
create policy "job files read" on storage.objects for select to authenticated
  using (bucket_id = 'job-photos' and exists (
    select 1 from public.jobs j where j.id::text = (storage.foldername(name))[1]
      and (public.is_admin() or j.rep_id = auth.uid())));
create policy "job files add" on storage.objects for insert to authenticated
  with check (bucket_id = 'job-photos' and exists (
    select 1 from public.jobs j where j.id::text = (storage.foldername(name))[1]
      and (public.is_admin() or j.rep_id = auth.uid())));
create policy "job files delete" on storage.objects for delete to authenticated
  using (bucket_id = 'job-photos' and (public.is_admin() or owner = auth.uid()));

-- rep photos: everyone signed in can see them; only admins upload/change
create policy "rep photos read"  on storage.objects for select to authenticated using (bucket_id = 'rep-photos');
create policy "rep photos admin" on storage.objects for all to authenticated
  using (bucket_id = 'rep-photos' and public.is_admin()) with check (bucket_id = 'rep-photos' and public.is_admin());

-- ───────────── table permissions for signed-in users (new projects don't grant these by default) ─────────────
grant usage on schema public to authenticated;
grant select, insert, update, delete on all tables in schema public to authenticated;
grant usage, select on all sequences in schema public to authenticated;
grant execute on all functions in schema public to authenticated;
alter default privileges in schema public grant select, insert, update, delete on tables to authenticated;
alter default privileges in schema public grant usage, select on sequences to authenticated;

-- ───────────── after running this ─────────────
-- 1) Authentication → Users → "Add user" → create your admin login (email + password, tick "Auto Confirm").
-- 2) Then run, with that email:
--      update public.profiles set role = 'admin', full_name = 'Lucas' where email = 'YOUR-EMAIL-HERE';
