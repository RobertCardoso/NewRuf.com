-- New Rüf app — turned-off logins see nothing (run once in Supabase → SQL Editor → Run)
-- A person whose profile is not active can't read or change any jobs, doors or photos,
-- even if they still had an open session from before they were turned off.

create or replace function public.can_see(owner_id uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.profiles me where me.id = auth.uid() and me.active)
     and ( public.is_admin()
        or owner_id = auth.uid()
        or exists (select 1 from public.profiles p
                   where p.id = owner_id and p.supervisor_id = auth.uid() and p.active) )
$$;
grant execute on function public.can_see(uuid) to authenticated;

drop policy if exists "photos delete" on public.job_photos;
create policy "photos delete" on public.job_photos for delete to authenticated
  using (public.is_admin() or (uploaded_by = auth.uid()
         and exists (select 1 from public.profiles me where me.id = auth.uid() and me.active)));
