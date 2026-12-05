-- New Rüf app — allow deleting a supervisor or rep login (run once in Supabase → SQL Editor → Run)
-- When a login is deleted:
--   • their logged doors are deleted with them
--   • "created by" / "uploaded by" marks on jobs and photos are cleared (the jobs and photos stay)
--   • reps on a deleted supervisor's team become "No team" (already set up in 02)
-- A person who still owns jobs can't be deleted (keeps sales history safe): turn their login off instead.

alter table public.knocks drop constraint if exists knocks_rep_id_fkey;
alter table public.knocks add constraint knocks_rep_id_fkey
  foreign key (rep_id) references public.profiles(id) on delete cascade;

alter table public.jobs drop constraint if exists jobs_created_by_fkey;
alter table public.jobs add constraint jobs_created_by_fkey
  foreign key (created_by) references public.profiles(id) on delete set null;

alter table public.job_photos drop constraint if exists job_photos_uploaded_by_fkey;
alter table public.job_photos add constraint job_photos_uploaded_by_fkey
  foreign key (uploaded_by) references public.profiles(id) on delete set null;
