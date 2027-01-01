-- 관리자 두 단계: 1 관리자, 2 최고관리자
alter table public.bucket27_admin drop constraint if exists bucket27_admin_id_check;
alter table public.bucket27_admin add constraint bucket27_admin_id_check check (id in (1,2));
alter table public.bucket27_sessions add column if not exists is_super boolean not null default false;

create or replace function public.bucket27_super(p_token text) returns boolean language sql stable security definer set search_path to 'public','extensions' as
$$ select exists(select 1 from bucket27_sessions where token_hash = encode(digest(coalesce(p_token,''),'sha256'),'hex') and expires_at > now() and is_super) $$;

create or replace function public.bucket27_role(p_token text) returns text language sql stable security definer set search_path to 'public','extensions' as
$$ select case when bucket27_super(p_token) then 'super' when bucket27_chk(p_token) then 'admin' end $$;

create or replace function public.bucket27_login(p_pw text) returns text language plpgsql security definer set search_path to 'public','extensions' as $$
declare t text; fails int; who int;
begin
  delete from bucket27_attempts where at < now() - interval '1 day';
  delete from bucket27_sessions where expires_at < now();
  select count(*) into fails from bucket27_attempts where at > now() - interval '10 minutes' and not ok;
  if fails >= 8 then return 'locked'; end if;
  select id into who from bucket27_admin where crypt(coalesce(p_pw,''), pw_hash) = pw_hash order by id desc limit 1;
  if who is null then insert into bucket27_attempts(ok) values (false); return null; end if;
  t := encode(gen_random_bytes(24), 'hex');
  insert into bucket27_sessions(token_hash, expires_at, is_super) values (encode(digest(t,'sha256'),'hex'), now() + interval '8 hours', who = 2);
  insert into bucket27_attempts(ok) values (true);
  return t;
end $$;

create or replace function public.bucket27_save(p_token text, p_data jsonb) returns void language plpgsql security definer set search_path to 'public','extensions' as $$
begin
  if not bucket27_chk(p_token) then raise exception 'unauthorized'; end if;
  if not bucket27_super(p_token) then raise exception 'super_required'; end if;
  if jsonb_typeof(p_data) is distinct from 'object' then raise exception 'invalid'; end if;
  if length(p_data::text) > 60000 then raise exception 'too_large'; end if;
  insert into bucket27_site(key, data, updated_at) values ('texts', p_data, now())
  on conflict (key) do update set data = excluded.data, updated_at = now();
end $$;

-- 로그인한 사람 자신의 비밀번호만 바꾼다
create or replace function public.bucket27_change_pw(p_token text, p_old text, p_new text) returns text language plpgsql security definer set search_path to 'public','extensions' as $$
declare h text; fails int; who int; other text;
begin
  if not bucket27_chk(p_token) then raise exception 'unauthorized'; end if;
  who := case when bucket27_super(p_token) then 2 else 1 end;
  if length(coalesce(p_new,'')) < 6 or length(p_new) > 72 then return 'length'; end if;
  select count(*) into fails from bucket27_attempts where at > now() - interval '10 minutes' and not ok;
  if fails >= 8 then return 'locked'; end if;
  select pw_hash into h from bucket27_admin where id = who;
  if h is null or crypt(coalesce(p_old,''), h) <> h then insert into bucket27_attempts(ok) values (false); return 'bad'; end if;
  select pw_hash into other from bucket27_admin where id = 3 - who;
  if other is not null and crypt(p_new, other) = other then return 'same'; end if;
  update bucket27_admin set pw_hash = crypt(p_new, gen_salt('bf')) where id = who;
  delete from bucket27_sessions where is_super = (who = 2) and token_hash <> encode(digest(p_token,'sha256'),'hex');
  return 'ok';
end $$;

-- 함께 보는 소원
create sequence if not exists public.bucket27_wall_seq;
create table if not exists public.bucket27_wall (
  id bigserial primary key, year int not null, name text not null default '', body text not null,
  kind text not null check (kind in ('trip','body','learn','people','work','me')),
  cheers int not null default 0, status text not null default 'ok' check (status in ('ok','wait','hide')),
  seq bigint, key_hash text not null, at timestamptz not null default now()
);
create index if not exists bucket27_wall_year_seq on public.bucket27_wall (year, seq desc) where status = 'ok';
create table if not exists public.bucket27_wall_rate (who text not null, what text not null, at timestamptz not null default now());
create index if not exists bucket27_wall_rate_i on public.bucket27_wall_rate (what, who, at);
alter table public.bucket27_wall enable row level security;
alter table public.bucket27_wall_rate enable row level security;
revoke all on public.bucket27_wall, public.bucket27_wall_rate from anon, authenticated;
revoke all on sequence public.bucket27_wall_seq, public.bucket27_wall_id_seq from anon, authenticated;

-- 짧은 시간에 너무 많이 보내는 것만 막는다 (행사장은 한 와이파이를 함께 쓰므로 넉넉하게)
create or replace function public.bucket27_wall_ok(p_what text, p_max int) returns boolean language plpgsql security definer set search_path to 'public','extensions' as $$
declare w text; n int;
begin
  w := encode(digest(coalesce(split_part(nullif(current_setting('request.headers', true),'')::json->>'x-forwarded-for', ',', 1),'-') || to_char(now(),'YYYYMMDD'),'sha256'),'hex');
  delete from bucket27_wall_rate where at < now() - interval '10 minutes';
  select count(*) into n from bucket27_wall_rate where what = p_what and who = w;
  if n >= p_max then return false; end if;
  select count(*) into n from bucket27_wall_rate where what = p_what;
  if n >= p_max * 8 then return false; end if;
  insert into bucket27_wall_rate(who, what) values (w, p_what);
  return true;
end $$;

create or replace function public.bucket27_wall_post(p_year int, p_name text, p_body text, p_kind text) returns jsonb language plpgsql security definer set search_path to 'public','extensions' as $$
declare m text; b text; n text; k text; st text := 'ok'; r bucket27_wall; flat text;
begin
  select coalesce(data->>'wall','open') into m from bucket27_site where key = 'texts';
  if m = 'off' then return jsonb_build_object('error','closed'); end if;
  b := btrim(regexp_replace(coalesce(p_body,''), '[[:cntrl:][:space:]]+', ' ', 'g'));
  n := btrim(regexp_replace(coalesce(p_name,''), '[[:cntrl:][:space:]]+', ' ', 'g'));
  if length(b) < 1 or length(b) > 60 or length(n) > 12 or p_year not between 2026 and 2099 then return jsonb_build_object('error','invalid'); end if;
  if p_kind not in ('trip','body','learn','people','work','me') then return jsonb_build_object('error','invalid'); end if;
  flat := lower(regexp_replace(n || b, '[^0-9a-zA-Z가-힣ㄱ-ㅎ]', '', 'g'));
  if flat ~ '01[016789][0-9]{7,8}' or (n || ' ' || b) ~* '(https?:|www\.|[a-z0-9]\.(com|net|kr|me)|[a-z0-9._]+@[a-z0-9]+\.)' then return jsonb_build_object('error','private'); end if;
  if flat ~ '(시발|씨발|ㅅㅂ|ㅆㅂ|병신|ㅂㅅ|좆|개새끼|지랄|fuck|섹스)' then return jsonb_build_object('error','words'); end if;
  if m = 'check' or flat ~ '(자살|죽고싶|죽이고|죽여)' then st := 'wait'; end if;
  if not bucket27_wall_ok('post', 150) then return jsonb_build_object('error','busy'); end if;
  k := encode(gen_random_bytes(12),'hex');
  insert into bucket27_wall(year,name,body,kind,status,seq,key_hash) values (p_year,n,b,p_kind,st,case when st='ok' then nextval('bucket27_wall_seq') end,encode(digest(k,'sha256'),'hex')) returning * into r;
  return jsonb_build_object('id',r.id,'seq',r.seq,'key',k,'status',st);
end $$;

-- p_after: 그 뒤 새 소원만, p_before: 더 이전 소원
create or replace function public.bucket27_wall_list(p_year int, p_after bigint default null, p_before bigint default null) returns jsonb language sql stable security definer set search_path to 'public' as $$
  select jsonb_build_object(
    'total',(select count(*) from bucket27_wall where year = p_year and status = 'ok'),
    'items',coalesce((select jsonb_agg(jsonb_build_object('id',id,'s',seq,'n',name,'t',body,'k',kind,'c',cheers) order by seq desc) from
      (select * from bucket27_wall where year = p_year and status = 'ok' and (p_after is null or seq > p_after) and (p_before is null or seq < p_before) order by seq desc limit 60) q),'[]'::jsonb))
$$;

create or replace function public.bucket27_wall_cheer(p_id bigint) returns int language plpgsql security definer set search_path to 'public','extensions' as $$
declare c int;
begin
  if not bucket27_wall_ok('cheer', 600) then return null; end if;
  update bucket27_wall set cheers = cheers + 1 where id = p_id and status = 'ok' returning cheers into c;
  return c;
end $$;

create or replace function public.bucket27_wall_remove(p_id bigint, p_key text) returns boolean language plpgsql security definer set search_path to 'public','extensions' as $$
begin
  delete from bucket27_wall where id = p_id and key_hash = encode(digest(coalesce(p_key,''),'sha256'),'hex');
  return found;
end $$;

create or replace function public.bucket27_wall_all(p_token text, p_year int) returns jsonb language plpgsql stable security definer set search_path to 'public','extensions' as $$
begin
  if not bucket27_chk(p_token) then raise exception 'unauthorized'; end if;
  return coalesce((select jsonb_agg(jsonb_build_object('id',id,'n',name,'t',body,'k',kind,'c',cheers,'st',status,'at',at) order by (status='wait') desc, id desc) from
    (select * from bucket27_wall where year = p_year order by (status='wait') desc, id desc limit 1000) q),'[]'::jsonb);
end $$;

create or replace function public.bucket27_wall_set(p_token text, p_id bigint, p_status text) returns boolean language plpgsql security definer set search_path to 'public','extensions' as $$
begin
  if not bucket27_chk(p_token) then raise exception 'unauthorized'; end if;
  if p_status = 'del' then delete from bucket27_wall where id = p_id; return found; end if;
  if p_status not in ('ok','hide') then raise exception 'invalid'; end if;
  update bucket27_wall set status = p_status, seq = case when p_status = 'ok' then nextval('bucket27_wall_seq') else seq end where id = p_id and status <> p_status;
  return found;
end $$;

revoke all on function public.bucket27_super(text), public.bucket27_role(text), public.bucket27_wall_ok(text,int), public.bucket27_wall_post(int,text,text,text), public.bucket27_wall_list(int,bigint,bigint), public.bucket27_wall_cheer(bigint), public.bucket27_wall_remove(bigint,text), public.bucket27_wall_all(text,int), public.bucket27_wall_set(text,bigint,text) from public, anon, authenticated;
grant execute on function public.bucket27_role(text), public.bucket27_wall_post(int,text,text,text), public.bucket27_wall_list(int,bigint,bigint), public.bucket27_wall_cheer(bigint), public.bucket27_wall_remove(bigint,text), public.bucket27_wall_all(text,int), public.bucket27_wall_set(text,bigint,text) to anon;
notify pgrst, 'reload schema';
