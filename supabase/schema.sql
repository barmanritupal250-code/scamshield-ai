-- ==========================================================================
-- ScamShield AI — Supabase PostgreSQL Schema with Row-Level Security (RLS)
-- Run this in Supabase Dashboard → SQL Editor to initialize the database.
-- ==========================================================================

-- 1. User Profiles (extends auth.users)
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  email text,
  display_name text not null check (char_length(display_name) between 2 and 80),
  role text not null default 'user' check (role in ('user', 'admin')),
  plan text not null default 'Free' check (plan in ('Free', 'Starter', 'Pro', 'Business')),
  language text not null default 'en' check (char_length(language) between 2 and 16),
  theme text not null default 'dark' check (theme in ('dark', 'light', 'system')),
  privacy_save_history boolean not null default true,
  privacy_redact_otp boolean not null default true,
  created_at timestamptz not null default now()
);

-- 2. Scan History & Saved Reports (strictly private per user email / auth.uid())
create table if not exists public.scans (
  id bigserial primary key,
  user_id uuid not null references auth.users(id) on delete cascade,
  owner_email text,
  scan_type text not null check (scan_type in ('message', 'link', 'job', 'image')),
  input_preview text not null check (char_length(input_preview) <= 300),
  risk_score int not null check (risk_score between 0 and 95),
  risk_level text not null check (risk_level in ('low', 'moderate', 'elevated', 'high', 'unknown')),
  language text not null default 'en' check (char_length(language) between 2 and 16),
  report_json jsonb not null,
  is_saved boolean not null default false,
  created_at timestamptz not null default now()
);

-- 3. Admin-Managed Scam Patterns
create table if not exists public.scam_patterns (
  id bigserial primary key,
  pattern text not null check (char_length(pattern) between 3 and 120),
  category text not null check (char_length(category) <= 60),
  severity text not null default 'medium' check (severity in ('low', 'medium', 'high')),
  language text not null default 'all' check (char_length(language) between 2 and 16),
  description text not null default '',
  is_active boolean not null default true,
  created_at timestamptz not null default now()
);

-- 4. Scam Alerts (publicly readable)
create table if not exists public.scam_alerts (
  id bigserial primary key,
  title text not null,
  category text not null,
  severity text not null check (severity in ('low', 'medium', 'high')),
  summary text not null,
  advice text not null,
  created_at timestamptz not null default now()
);

-- 5. User Reports (suspicious messages/links submitted for review)
create table if not exists public.user_reports (
  id bigserial primary key,
  user_id uuid references auth.users(id) on delete set null,
  report_type text not null check (report_type in ('message', 'link', 'job', 'other')),
  target_excerpt text not null check (char_length(target_excerpt) <= 400),
  description text not null default '' check (char_length(description) <= 600),
  status text not null default 'open' check (status in ('open', 'reviewing', 'resolved')),
  created_at timestamptz not null default now()
);

-- 6. User Feedback
create table if not exists public.feedback (
  id bigserial primary key,
  user_id uuid references auth.users(id) on delete set null,
  rating int not null default 5 check (rating between 1 and 5),
  comment text not null check (char_length(comment) <= 800),
  status text not null default 'new' check (status in ('new', 'reviewed')),
  created_at timestamptz not null default now()
);

-- 7. Personal Watchlist
create table if not exists public.watchlist (
  id bigserial primary key,
  user_id uuid not null references auth.users(id) on delete cascade,
  value text not null check (char_length(value) between 2 and 100),
  created_at timestamptz not null default now()
);

-- Helper: Check whether current user is admin
create or replace function public.is_admin()
returns boolean language sql stable security definer as $$
  select exists (
    select 1 from public.profiles
    where id = auth.uid() and role = 'admin'
  );
$$;

-- ==========================================================================
-- Row-Level Security (RLS)
-- ==========================================================================
alter table public.profiles enable row level security;
alter table public.scans enable row level security;
alter table public.scam_patterns enable row level security;
alter table public.scam_alerts enable row level security;
alter table public.user_reports enable row level security;
alter table public.feedback enable row level security;
alter table public.watchlist enable row level security;

-- Profiles: users manage own profile (cannot self-promote to admin!)
create policy "Users view own profile" on public.profiles
  for select using (auth.uid() = id or public.is_admin());
create policy "Users insert own profile" on public.profiles
  for insert with check (auth.uid() = id and role = 'user');
create policy "Users update own profile" on public.profiles
  for update using (auth.uid() = id)
  with check (auth.uid() = id and role = (select role from public.profiles where id = auth.uid()));

-- Scans: strictly private to each user's own account/email
create policy "Users view own scans" on public.scans
  for select using (auth.uid() = user_id);
create policy "Users insert own scans" on public.scans
  for insert with check (auth.uid() = user_id);
create policy "Users update own scans" on public.scans
  for update using (auth.uid() = user_id) with check (auth.uid() = user_id);
create policy "Users delete own scans" on public.scans
  for delete using (auth.uid() = user_id);

-- Alerts & active patterns: public read, admin write
create policy "Public read scam alerts" on public.scam_alerts for select using (true);
create policy "Admin manage scam alerts" on public.scam_alerts for all using (public.is_admin());

create policy "Public read active patterns" on public.scam_patterns
  for select using (is_active = true or public.is_admin());
create policy "Admin manage patterns" on public.scam_patterns
  for all using (public.is_admin());

-- User reports: authenticated or anon insert; owner/admin read; admin update
create policy "Submit user reports" on public.user_reports
  for insert with check (user_id is null or auth.uid() = user_id);
create policy "View own or admin reports" on public.user_reports
  for select using (auth.uid() = user_id or public.is_admin());
create policy "Admin update reports" on public.user_reports
  for update using (public.is_admin());

-- Feedback: insert allowed; admin read/update
create policy "Submit feedback" on public.feedback
  for insert with check (user_id is null or auth.uid() = user_id);
create policy "Admin manage feedback" on public.feedback
  for all using (public.is_admin());

-- Watchlist: strict per-owner
create policy "Users manage own watchlist" on public.watchlist
  for all using (auth.uid() = user_id) with check (auth.uid() = user_id);

-- Indexes
create index if not exists idx_scans_user_created on public.scans(user_id, created_at desc);
create index if not exists idx_patterns_active on public.scam_patterns(is_active);
create index if not exists idx_watchlist_user on public.watchlist(user_id);

-- Seed starter scam alerts
insert into public.scam_alerts (title, category, severity, summary, advice)
values
  ('Fake Electricity Bill Unpaid WhatsApp Alerts', 'Impersonation', 'high',
   'Messages claim power will be cut tonight unless you click a link or call a personal number.',
   'Always check bills directly in the official utility app. Never install APKs from WhatsApp.'),
  ('UPI Receive Money QR & Collect Request Trap', 'UPI Scam', 'high',
   'Scammers send QR codes or collect requests claiming scanning credits money.',
   'Entering your UPI PIN ALWAYS sends money — never needed to receive funds.'),
  ('Telegram / YouTube Like & Earn Task Jobs', 'Fake Job', 'high',
   'Small initial payouts build trust before demanding prepaid deposits.',
   'Legitimate companies never charge registration or task deposit fees.')
on conflict do nothing;
