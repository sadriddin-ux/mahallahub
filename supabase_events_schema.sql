create table if not exists public.events (
    id uuid primary key default gen_random_uuid(),
    title text not null check (char_length(btrim(title)) between 3 and 120),
    category text not null check (category in ('sport', 'academic')),
    scope text not null check (scope in ('mahalla', 'school')),
    discipline text not null check (char_length(btrim(discipline)) between 2 and 80),
    format text not null check (format in ('team', 'individual')),
    starts_at timestamptz not null,
    location text not null check (char_length(btrim(location)) between 2 and 160),
    description text not null default '' check (char_length(description) <= 1000),
    created_by uuid not null default auth.uid() references auth.users(id),
    created_at timestamptz not null default now()
);

create table if not exists public.event_admins (
    user_id uuid primary key references auth.users(id) on delete cascade,
    granted_at timestamptz not null default now()
);

create table if not exists public.event_registrations (
    id uuid primary key default gen_random_uuid(),
    event_id uuid not null references public.events(id) on delete cascade,
    user_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
    participant_name text not null check (char_length(btrim(participant_name)) between 2 and 100),
    organization text not null check (char_length(btrim(organization)) between 2 and 120),
    created_at timestamptz not null default now(),
    unique (event_id, user_id)
);

create index if not exists events_starts_at_idx on public.events (starts_at);
create index if not exists event_registrations_event_id_idx on public.event_registrations (event_id);

alter table public.events enable row level security;
alter table public.event_admins enable row level security;
alter table public.event_registrations enable row level security;

grant select on public.events to anon, authenticated;
grant insert, update, delete on public.events to authenticated;
grant select on public.event_admins to authenticated;
grant select, insert, delete on public.event_registrations to authenticated;

drop policy if exists "Anyone can view events" on public.events;
create policy "Anyone can view events"
    on public.events for select
    to anon, authenticated
    using (true);

drop policy if exists "Admins can create events" on public.events;
create policy "Admins can create events"
    on public.events for insert
    to authenticated
    with check (
        created_by = auth.uid()
        and exists (
            select 1
            from public.event_admins
            where user_id = auth.uid()
        )
    );

drop policy if exists "Admins can update events" on public.events;
create policy "Admins can update events"
    on public.events for update
    to authenticated
    using (
        created_by = auth.uid()
        and exists (
            select 1
            from public.event_admins
            where user_id = auth.uid()
        )
    )
    with check (
        created_by = auth.uid()
        and exists (
            select 1
            from public.event_admins
            where user_id = auth.uid()
        )
    );

drop policy if exists "Admins can delete events" on public.events;
create policy "Admins can delete events"
    on public.events for delete
    to authenticated
    using (
        exists (
            select 1
            from public.event_admins
            where user_id = auth.uid()
        )
    );

drop policy if exists "Users can view their admin status" on public.event_admins;
create policy "Users can view their admin status"
    on public.event_admins for select
    to authenticated
    using (user_id = auth.uid());

drop policy if exists "Users can view their own registrations" on public.event_registrations;
create policy "Users can view their own registrations"
    on public.event_registrations for select
    to authenticated
    using (user_id = auth.uid());

drop policy if exists "Users can register themselves" on public.event_registrations;
create policy "Users can register themselves"
    on public.event_registrations for insert
    to authenticated
    with check (user_id = auth.uid());

drop policy if exists "Users can cancel their own registrations" on public.event_registrations;
create policy "Users can cancel their own registrations"
    on public.event_registrations for delete
    to authenticated
    using (user_id = auth.uid());

create or replace function public.get_event_registration_counts()
returns table (event_id uuid, registration_count bigint)
language sql
stable
security definer
set search_path = ''
as $$
    select registration.event_id, count(*)::bigint
    from public.event_registrations as registration
    group by registration.event_id
$$;

revoke all on function public.get_event_registration_counts() from public;
grant execute on function public.get_event_registration_counts() to anon, authenticated;
