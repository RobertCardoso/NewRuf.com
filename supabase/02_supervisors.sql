-- New Rüf app — supervisors and teams (run once in Supabase → SQL Editor → Create a new snippet → Run)
-- Adds a 'supervisor' role and links each rep to a supervisor.
-- Admin: sees everything. Supervisor: sees themself + reps whose supervisor_id is them. Rep: sees only their own.

-- 1) new role + team link
alter table public.profiles drop constraint if exists profiles_role_check;
alter table public.profiles add constraint profiles_role_check check (role in ('admin', 'supervisor', 'rep'));
alter table public.profiles add column if not exists supervisor_id uuid references public.profiles(id) on delete set null;
create index if not exists profiles_supervisor_idx on public.profiles(supervisor_id);

-- 2) one rule used everywhere: can the signed-in user see data owned by this person?
create or replace function public.can_see(owner_id uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select public.is_admin()
      or owner_id = auth.uid()
      or exists (select 1 from public.profiles p
                 where p.id = owner_id and p.supervisor_id = auth.uid() and p.active)
$$;
grant execute on function public.can_see(uuid) to authenticated;

-- 3) jobs
drop policy if exists "jobs read"   on public.jobs;
drop policy if exists "jobs insert" on public.jobs;
drop policy if exists "jobs update" on public.jobs;
create policy "jobs read"   on public.jobs for select to authenticated using (public.can_see(rep_id));
create policy "jobs insert" on public.jobs for insert to authenticated with check (public.can_see(rep_id));
create policy "jobs update" on public.jobs for update to authenticated using (public.can_see(rep_id)) with check (public.can_see(rep_id));

-- 4) doors
drop policy if exists "knocks read"   on public.knocks;
drop policy if exists "knocks insert" on public.knocks;
drop policy if exists "knocks update" on public.knocks;
drop policy if exists "knocks delete" on public.knocks;
create policy "knocks read"   on public.knocks for select to authenticated using (public.can_see(rep_id));
create policy "knocks insert" on public.knocks for insert to authenticated with check (public.can_see(rep_id));
create policy "knocks update" on public.knocks for update to authenticated using (public.can_see(rep_id)) with check (public.can_see(rep_id));
create policy "knocks delete" on public.knocks for delete to authenticated using (public.can_see(rep_id));

-- 5) job photos (rows + files follow the job's owner)
drop policy if exists "photos read"   on public.job_photos;
drop policy if exists "photos insert" on public.job_photos;
create policy "photos read" on public.job_photos for select to authenticated
  using (exists (select 1 from public.jobs j where j.id = job_id and public.can_see(j.rep_id)));
create policy "photos insert" on public.job_photos for insert to authenticated
  with check (exists (select 1 from public.jobs j where j.id = job_id and public.can_see(j.rep_id)));

drop policy if exists "job files read" on storage.objects;
drop policy if exists "job files add"  on storage.objects;
create policy "job files read" on storage.objects for select to authenticated
  using (bucket_id = 'job-photos' and exists (
    select 1 from public.jobs j where j.id::text = (storage.foldername(name))[1] and public.can_see(j.rep_id)));
create policy "job files add" on storage.objects for insert to authenticated
  with check (bucket_id = 'job-photos' and exists (
    select 1 from public.jobs j where j.id::text = (storage.foldername(name))[1] and public.can_see(j.rep_id)));

-- ───────────── how to use ─────────────
-- Make someone a supervisor (create their login first in Authentication → Users → Add user):
--   update public.profiles set role = 'supervisor', full_name = 'Name', title = 'Sales Supervisor'
--   where lower(email) = 'supervisor@email.com';
--
-- Put a rep on a supervisor's team:
--   update public.profiles
--   set supervisor_id = (select id from public.profiles where lower(email) = 'supervisor@email.com')
--   where lower(email) = 'rep@email.com';
--
-- See who is on which team:
--   select r.full_name as rep, r.email, s.full_name as supervisor
--   from public.profiles r left join public.profiles s on s.id = r.supervisor_id
--   where r.role = 'rep' order by s.full_name, r.full_name;
