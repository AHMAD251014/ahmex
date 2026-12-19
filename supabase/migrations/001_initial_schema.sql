-- AHMEX Supabase PostgreSQL Initial Schema & RLS Policies
-- Run in Supabase SQL editor or via Supabase CLI migrations.

create extension if not exists "pgcrypto";

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  display_name text not null check (char_length(display_name) between 2 and 80),
  email text not null unique,
  avatar_url text,
  organization text,
  created_at timestamptz not null default now()
);

create table if not exists public.threat_incidents (
  id text primary key,
  title text not null,
  category text not null check (category in (
    'Ransomware', 'Phishing', 'DDoS', 'Malware', 'Data Breach',
    'Vulnerability Exploitation', 'Other Incidents'
  )),
  severity text not null check (severity in ('Critical', 'High', 'Medium', 'Low', 'Unknown')),
  description text not null,
  affected_sector text,
  country text not null,
  region text not null check (region in (
    'North America', 'Europe', 'Asia', 'South America', 'Africa', 'Oceania'
  )),
  latitude double precision not null,
  longitude double precision not null,
  source_name text not null,
  source_url text not null,
  source_published_at timestamptz not null,
  last_updated_at timestamptz not null default now(),
  verification_status text not null check (verification_status in (
    'Confirmed', 'Reported', 'Under Investigation', 'Unverified'
  )),
  confidence integer not null check (confidence between 0 and 100),
  record_type text not null,
  created_at timestamptz not null default now()
);

create index if not exists idx_threat_incidents_published on public.threat_incidents (source_published_at desc);
create index if not exists idx_threat_incidents_category on public.threat_incidents (category);
create index if not exists idx_threat_incidents_severity on public.threat_incidents (severity);

create table if not exists public.threat_indicators (
  id text primary key,
  indicator_type text not null,
  indicator_value text not null,
  category text not null,
  source_name text not null,
  source_url text not null,
  confidence integer not null check (confidence between 0 and 100),
  first_seen timestamptz not null,
  last_seen timestamptz not null
);

create table if not exists public.footprint_assessments (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  asset_type text not null check (asset_type in ('domain', 'ip', 'url', 'username', 'email', 'privacy', 'email_checklist')),
  asset_identifier text not null,
  exposure_score integer not null check (exposure_score between 0 and 100),
  findings jsonb not null default '[]'::jsonb,
  recommendations jsonb not null default '[]'::jsonb,
  sources_checked jsonb not null default '[]'::jsonb,
  limitations jsonb not null default '[]'::jsonb,
  created_at timestamptz not null default now()
);

create index if not exists idx_footprint_user on public.footprint_assessments (user_id, created_at desc);

create table if not exists public.academy_courses (
  id text primary key,
  title text not null,
  category text not null,
  description text not null,
  difficulty text not null check (difficulty in ('Beginner', 'Intermediate', 'Advanced')),
  estimated_duration integer not null,
  published boolean not null default true
);

create table if not exists public.academy_lessons (
  id text primary key,
  course_id text not null references public.academy_courses(id) on delete cascade,
  title text not null,
  content jsonb not null,
  lesson_order integer not null
);

create table if not exists public.user_progress (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  lesson_id text not null,
  completion_status text not null check (completion_status in ('completed', 'in_progress')),
  completed_at timestamptz not null default now(),
  unique (user_id, lesson_id)
);

create table if not exists public.quiz_attempts (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  quiz_id text not null,
  score integer not null check (score >= 0),
  total_questions integer not null check (total_questions > 0),
  created_at timestamptz not null default now()
);

create table if not exists public.saved_reports (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  report_type text not null,
  report_data jsonb not null,
  created_at timestamptz not null default now()
);

create index if not exists idx_saved_reports_user on public.saved_reports (user_id, created_at desc);

create table if not exists public.threat_sync_logs (
  id uuid primary key default gen_random_uuid(),
  provider text not null,
  status text not null,
  records_processed integer not null default 0,
  error_message text,
  synced_at timestamptz not null default now()
);

-- Enable Row Level Security
alter table public.profiles enable row level security;
alter table public.threat_incidents enable row level security;
alter table public.threat_indicators enable row level security;
alter table public.footprint_assessments enable row level security;
alter table public.academy_courses enable row level security;
alter table public.academy_lessons enable row level security;
alter table public.user_progress enable row level security;
alter table public.quiz_attempts enable row level security;
alter table public.saved_reports enable row level security;
alter table public.threat_sync_logs enable row level security;

-- Public Read Policies for Intelligence & Academy Catalog
create policy "Public read threat incidents" on public.threat_incidents for select using (true);
create policy "Public read threat indicators" on public.threat_indicators for select using (true);
create policy "Public read academy courses" on public.academy_courses for select using (published = true);
create policy "Public read academy lessons" on public.academy_lessons for select using (true);

-- Strict Ownership Policies for User Data
create policy "Users view own profile" on public.profiles for select using (auth.uid() = id);
create policy "Users update own profile" on public.profiles for update using (auth.uid() = id);

create policy "Users manage own assessments" on public.footprint_assessments
  for all using (auth.uid() = user_id) with check (auth.uid() = user_id);

create policy "Users manage own progress" on public.user_progress
  for all using (auth.uid() = user_id) with check (auth.uid() = user_id);

create policy "Users manage own quiz attempts" on public.quiz_attempts
  for all using (auth.uid() = user_id) with check (auth.uid() = user_id);

create policy "Users manage own reports" on public.saved_reports
  for all using (auth.uid() = user_id) with check (auth.uid() = user_id);
