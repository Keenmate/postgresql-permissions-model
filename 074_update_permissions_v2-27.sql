/*
 * PostgreSQL Permissions Model — update v2.27
 * ===========================================
 *
 * What a tenant admin may read about a user (audit decision D-20), plus
 * permission fixes found by the user-1 test pass (audit/backlog.md).
 *
 *  - B-09 Reads about a user: tenant-local data (get_users_groups_and_permissions)
 *    only for a member of the caller's tenant and only that tenant's part; tenant 1
 *    sees every tenant. Global user data (identities, identity by email, MFA status,
 *    available tenants, last selected tenant, preferences) needs the permission in
 *    tenant 1; reading your own identity / MFA status is free.
 *  - B-10 get_effective_group_permissions checks that the group is in _tenant_id.
 *  - B-12 get_user_by_provider_oid needs users.get_user_identity in tenant 1;
 *    create_user_event about another user needs authentication.create_auth_event
 *    in tenant 1 (events about yourself stay free).
 *  - B-14 create_user_login_attempt / create_mfa_challenge_attempt check their
 *    permission in tenant 1 (lockout is global user state).
 *  - B-15 A targeted read (_tenant_id = 1, _target_tenant_id = N) checks the
 *    read-all permission in tenant 1, not in N (also finds soft-deleted tenants).
 *  - B-17 Reading an outbound secret from tenant 1 needs
 *    api_keys.read_outbound_secret in tenant 1, not only api_keys.search_all.
 */

set search_path = public, const, ext, stage, helpers, internal, unsecure, auth, triggers;

select *
from public.start_version_update('2.27', 'What a tenant admin may read about a user',
                                 _component := 'postgresql_permissionmodel',
                                 _description := 'D-20: tenant-local user data for members of the tenant, global user data in tenant 1; login/MFA attempts in tenant 1; group, event, oid and outbound secret permission fixes; targeted reads check tenant 1.');


-- B-15
create or replace function internal.resolve_cross_tenant_access(
    _user_id bigint,
    _correlation_id text,
    _all_perm_code text,
    _regular_perm_code text,
    _tenant_id integer,
    _target_tenant_id integer default null
) returns integer
    language plpgsql
as
$$
begin
    if _target_tenant_id is not null then
        -- filtering by specific tenant - only allowed from admin console
        if _tenant_id <> 1 then
            perform error.raise_34002(_tenant_id);
        end if;
        perform auth.has_permission(_user_id, _correlation_id, _all_perm_code, 1);  -- the caller is in tenant 1 (B-15)
        return _target_tenant_id;
    elsif _tenant_id = 1 then
        -- admin console without target tenant - show all
        perform auth.has_permission(_user_id, _correlation_id, _all_perm_code, _tenant_id);
        return null;
    else
        -- regular tenant - filter by own tenant
        perform auth.has_permission(_user_id, _correlation_id, _regular_perm_code, _tenant_id);
        return _tenant_id;
    end if;
end;
$$;

-- B-17
create or replace function auth.get_outbound_api_key_secret(
    _requested_by text,
    _user_id bigint,
    _correlation_id text,
    _service_code text,
    _tenant_id integer DEFAULT 1,
    _target_tenant_id integer default null
)
    returns TABLE(
        __api_key_id integer,
        __service_code text,
        __service_url text,
        __encrypted_secret bytea,
        __extra_data jsonb
    )
    stable
    rows 1
    language plpgsql
as
$$
declare
    __effective_tenant_id int;
begin
    if _tenant_id = 1 then
        -- search_all only reads keys; the secret itself needs read_outbound_secret (B-17)
        perform auth.has_permission(_user_id, _correlation_id, 'api_keys.read_outbound_secret', 1);
    end if;

    __effective_tenant_id := internal.resolve_cross_tenant_access(
        _user_id, _correlation_id, 'api_keys.search_all', 'api_keys.read_outbound_secret', _tenant_id, _target_tenant_id);

    return query
        select ak.api_key_id, ak.service_code, ak.service_url,
               ak.encrypted_secret, ak.extra_data
        from auth.api_key ak
        where (__effective_tenant_id is null or ak.tenant_id = __effective_tenant_id)
          and ak.key_type = 'outbound'
          and ak.service_code = lower(_service_code)
          and (ak.expire_at is null or ak.expire_at > now());

    -- Read operation - journal message omitted for performance
    -- Use audit events for security-sensitive access tracking if needed
end;
$$;

-- B-17
create or replace function auth.get_outbound_api_key_secret_by_id(
    _requested_by text,
    _user_id bigint,
    _correlation_id text,
    _api_key_id integer,
    _tenant_id integer DEFAULT 1,
    _target_tenant_id integer default null
)
    returns TABLE(
        __api_key_id integer,
        __service_code text,
        __service_url text,
        __encrypted_secret bytea,
        __extra_data jsonb
    )
    stable
    rows 1
    language plpgsql
as
$$
declare
    __effective_tenant_id int;
begin
    if _tenant_id = 1 then
        -- search_all only reads keys; the secret itself needs read_outbound_secret (B-17)
        perform auth.has_permission(_user_id, _correlation_id, 'api_keys.read_outbound_secret', 1);
    end if;

    __effective_tenant_id := internal.resolve_cross_tenant_access(
        _user_id, _correlation_id, 'api_keys.search_all', 'api_keys.read_outbound_secret', _tenant_id, _target_tenant_id);

    return query
        select ak.api_key_id, ak.service_code, ak.service_url,
               ak.encrypted_secret, ak.extra_data
        from auth.api_key ak
        where (__effective_tenant_id is null or ak.tenant_id = __effective_tenant_id)
          and ak.key_type = 'outbound'
          and ak.api_key_id = _api_key_id
          and (ak.expire_at is null or ak.expire_at > now());
end;
$$;

-- B-14
create or replace function auth.create_user_login_attempt(_created_by text, _user_id bigint, _correlation_id text, _provider_code text, _provider_uid text, _target_user_id bigint, _is_credential_valid boolean, _request_context jsonb DEFAULT NULL::jsonb, _tenant_id integer default 1)
    returns TABLE(__event_id integer, __outcome_code text, __user_event_id bigint, __failed_login_count integer, __max_failed_attempts integer, __locked_until timestamp with time zone)
    rows 1
    language plpgsql
as
$$
declare
	__uid            text;
	__check          record;
	__state          record;
	___user_event_id bigint;
begin
	perform
		auth.has_permission(_user_id, _correlation_id, 'authentication.create_user_login_attempt', 1);  -- global lockout state: permission in tenant 1 (D-20)

	__uid := case when lower(_provider_code) = 'email' then lower(trim(_provider_uid)) else _provider_uid end;

	if _target_user_id is null then
		select e.__user_event_id
		from unsecure.create_user_event(_created_by, _user_id, _correlation_id, 'user_login_failed', null
			, _request_context := _request_context
			, _event_data := jsonb_build_object('provider', _provider_code, 'provider_uid', __uid, 'reason', 'user_not_found')) e
		into ___user_event_id;

		return query select 33001, 'err_user_not_found', ___user_event_id, null::integer, null::integer, null::timestamptz;
		return;
	end if;

	select * from unsecure.check_user_can_login(_target_user_id, _provider_code, __uid) into __check;

	if __check.__event_id is not null then
		-- attempts while locked are logged but not counted, so a lock cannot escalate while it runs
		select e.__user_event_id
		from unsecure.create_user_event(_created_by, _user_id, _correlation_id, 'user_login_failed', _target_user_id
			, _request_context := _request_context
			, _event_data := jsonb_build_object('provider', _provider_code, 'provider_uid', __uid, 'reason', __check.__reason)) e
		into ___user_event_id;

		return query select __check.__event_id, __check.__outcome_code, ___user_event_id, null::integer, null::integer, __check.__locked_until;
		return;
	end if;

	if _is_credential_valid is distinct from true then
		select e.__user_event_id
		from unsecure.create_user_event(_created_by, _user_id, _correlation_id, 'user_login_failed', _target_user_id
			, _request_context := _request_context
			, _event_data := jsonb_build_object('provider', _provider_code, 'provider_uid', __uid
				, 'reason', case when _is_credential_valid is null then 'credential_missing' else 'wrong_password' end)) e
		into ___user_event_id;

		select * from unsecure.update_user_login_state(_created_by, _target_user_id, false) into __state;

		if __state.__is_lockout_triggered then
			perform unsecure.create_user_event(_created_by, _user_id, _correlation_id, 'user_auto_locked', _target_user_id
				, _request_context := _request_context
				, _event_data := jsonb_build_object('failed_login_count', __state.__failed_login_count
					, 'locked_until', __state.__locked_until));

			return query select 33004, 'err_user_locked', ___user_event_id, __state.__failed_login_count
				, __state.__max_failed_attempts, __state.__locked_until;
			return;
		end if;

		return query select 33001, 'err_user_not_found', ___user_event_id, __state.__failed_login_count
			, __state.__max_failed_attempts, null::timestamptz;
		return;
	end if;

	select * from unsecure.update_user_login_state(_created_by, _target_user_id, true) into __state;

	perform
		unsecure.update_last_used_provider(_target_user_id, _provider_code);

	select e.__user_event_id
	from unsecure.create_user_event(_created_by, _user_id, _correlation_id, 'user_logged_in', _target_user_id
		, _request_context := _request_context
		, _event_data := jsonb_build_object('provider', _provider_code, 'provider_uid', __uid)) e
	into ___user_event_id;

	-- actions (v2.25)
	perform unsecure.run_actions(_created_by, _user_id, _correlation_id, 'on_entry', _target_user_id, _provider_code);

	return query select 10010, 'user_logged_in', ___user_event_id, 0, __state.__max_failed_attempts, null::timestamptz;
end;
$$;

-- B-14
create or replace function auth.create_mfa_challenge_attempt(_created_by text, _user_id bigint, _correlation_id text, _target_user_id bigint, _token_uid text, _is_code_valid boolean, _recovery_code text DEFAULT NULL::text, _request_context jsonb DEFAULT NULL::jsonb, _tenant_id integer DEFAULT 1)
    returns TABLE(__event_id integer, __outcome_code text, __user_event_id bigint, __recovery_codes_remaining integer, __failed_login_count integer, __locked_until timestamp with time zone)
    rows 1
    language plpgsql
as
$$
declare
	__token          auth.token;
	__user_mfa_id    bigint;
	__recovery_hash  text;
	__recovery_codes text[];
	__check          record;
	__state          record;
	__failure_event_id     integer;
	__failure_outcome_code text;
	__failure_reason       text;
	___user_event_id bigint;
begin
	perform
		auth.has_permission(_user_id, _correlation_id, 'mfa.verify_mfa_challenge', 1);  -- global lockout state: permission in tenant 1 (D-20)

	select t.*
	from auth.token t
	where t.uid = _token_uid
		and t.token_type_code = 'mfa'
	into __token;

	-- token problems: logged, not counted toward the lockout
	if __token.token_id is null then
		__failure_event_id := 30005; __failure_outcome_code := 'err_token_not_found'; __failure_reason := 'token_not_found';
	elsif __token.token_state_code = 'used' then
		__failure_event_id := 30004; __failure_outcome_code := 'err_token_already_used'; __failure_reason := 'token_already_used';
	elsif __token.token_state_code <> 'valid' then
		__failure_event_id := 30002; __failure_outcome_code := 'err_token_invalid'; __failure_reason := 'token_' || __token.token_state_code;
	elsif __token.expires_at < now() then
		update auth.token
		set token_state_code = 'expired'
			, updated_at       = now()
			, updated_by       = _created_by
		where token_id = __token.token_id;

		__failure_event_id := 30002; __failure_outcome_code := 'err_token_invalid'; __failure_reason := 'token_expired';
	elsif __token.user_id <> _target_user_id then
		__failure_event_id := 30003; __failure_outcome_code := 'err_token_wrong_user'; __failure_reason := 'token_wrong_user';
	end if;

	if __failure_event_id is not null then
		select e.__user_event_id
		from unsecure.create_user_event(_created_by, _user_id, _correlation_id, 'mfa_challenge_failed', _target_user_id
			, _request_context := _request_context
			, _event_data := jsonb_build_object('token_uid', _token_uid, 'reason', __failure_reason)) e
		into ___user_event_id;

		return query select __failure_event_id, __failure_outcome_code, ___user_event_id, null::integer, null::integer, null::timestamptz;
		return;
	end if;

	select * from unsecure.check_user_can_login(_target_user_id) into __check;

	if __check.__event_id is not null then
		select e.__user_event_id
		from unsecure.create_user_event(_created_by, _user_id, _correlation_id, 'mfa_challenge_failed', _target_user_id
			, _request_context := _request_context
			, _event_data := jsonb_build_object('token_uid', _token_uid, 'reason', __check.__reason)) e
		into ___user_event_id;

		return query select __check.__event_id, __check.__outcome_code, ___user_event_id, null::integer, null::integer, __check.__locked_until;
		return;
	end if;

	__user_mfa_id := (__token.token_data ->> 'user_mfa_id')::bigint;

	select um.recovery_codes
	from auth.user_mfa um
	where um.user_mfa_id = __user_mfa_id
	into __recovery_codes;

	-- TOTP code
	if _is_code_valid then
		update auth.token
		set token_state_code = 'used'
			, used_at          = now()
			, updated_at       = now()
			, updated_by       = _created_by
		where token_id = __token.token_id;

		select * from unsecure.update_user_login_state(_created_by, _target_user_id, true) into __state;

		select e.__user_event_id
		from unsecure.create_user_event(_created_by, _user_id, _correlation_id, 'mfa_challenge_passed', _target_user_id
			, _request_context := _request_context
			, _event_data := jsonb_build_object('mfa_type', __token.token_data ->> 'mfa_type'
				, 'token_uid', _token_uid, 'method', 'totp')) e
		into ___user_event_id;

		return query select 10093, 'mfa_challenge_passed', ___user_event_id
			, coalesce(array_length(__recovery_codes, 1), 0), 0, null::timestamptz;
		return;
	end if;

	-- recovery code
	if _recovery_code is not null then
		__recovery_hash := encode(ext.digest(_recovery_code, 'sha256'), 'hex');

		if array_position(__recovery_codes, __recovery_hash) is not null then
			__recovery_codes := array_remove(__recovery_codes, __recovery_hash);

			update auth.user_mfa
			set recovery_codes = __recovery_codes
				, updated_at     = now()
				, updated_by     = _created_by
			where user_mfa_id = __user_mfa_id;

			update auth.token
			set token_state_code = 'used'
				, used_at          = now()
				, updated_at       = now()
				, updated_by       = _created_by
			where token_id = __token.token_id;

			select * from unsecure.update_user_login_state(_created_by, _target_user_id, true) into __state;

			select e.__user_event_id
			from unsecure.create_user_event(_created_by, _user_id, _correlation_id, 'mfa_recovery_used', _target_user_id
				, _request_context := _request_context
				, _event_data := jsonb_build_object('mfa_type', __token.token_data ->> 'mfa_type'
					, 'token_uid', _token_uid
					, 'recovery_codes_remaining', coalesce(array_length(__recovery_codes, 1), 0))) e
			into ___user_event_id;

			return query select 10094, 'mfa_recovery_used', ___user_event_id
				, coalesce(array_length(__recovery_codes, 1), 0), 0, null::timestamptz;
			return;
		end if;
	end if;

	-- neither valid: the token is spent, the failure counts toward the lockout
	update auth.token
	set token_state_code = 'failed'
		, updated_at       = now()
		, updated_by       = _created_by
	where token_id = __token.token_id;

	select e.__user_event_id
	from unsecure.create_user_event(_created_by, _user_id, _correlation_id, 'mfa_challenge_failed', _target_user_id
		, _request_context := _request_context
		, _event_data := jsonb_build_object('mfa_type', __token.token_data ->> 'mfa_type'
			, 'token_uid', _token_uid, 'reason', 'invalid_code')) e
	into ___user_event_id;

	select * from unsecure.update_user_login_state(_created_by, _target_user_id, false) into __state;

	if __state.__is_lockout_triggered then
		perform unsecure.create_user_event(_created_by, _user_id, _correlation_id, 'user_auto_locked', _target_user_id
			, _request_context := _request_context
			, _event_data := jsonb_build_object('failed_login_count', __state.__failed_login_count
				, 'locked_until', __state.__locked_until));

		return query select 33004, 'err_user_locked', ___user_event_id
			, coalesce(array_length(__recovery_codes, 1), 0), __state.__failed_login_count, __state.__locked_until;
		return;
	end if;

	return query select 38004, 'err_mfa_invalid_code', ___user_event_id
		, coalesce(array_length(__recovery_codes, 1), 0), __state.__failed_login_count, null::timestamptz;
end;
$$;

-- B-10
create or replace function auth.get_effective_group_permissions(_requested_by text, _user_id bigint, _correlation_id text, _group_id integer, _tenant_id integer DEFAULT 1)
    returns TABLE(__full_code text, __permission_title text, __perm_set_title text, __perm_set_code text, __perm_set_id integer, __assignment_id bigint)
    language plpgsql
as
$$
begin
	perform auth.has_permission(_user_id, _correlation_id, 'groups.get_permissions', _tenant_id);

	perform unsecure.validate_user_group_access(_user_id, _correlation_id, _group_id, _tenant_id, _is_manage := false);  -- B-10

	return query select * from unsecure.get_effective_group_permissions(_requested_by, _user_id, _group_id, _tenant_id);
end;
$$;

-- B-09
create or replace function auth.get_users_groups_and_permissions(_requested_by text, _user_id bigint, _correlation_id text, _target_user_id bigint, _tenant_id integer DEFAULT 1)
    returns TABLE(__tenant_id integer, __tenant_uuid uuid, __groups text[], __permissions text[], __short_code_permissions text[])
    rows 1
    language plpgsql
as
$$
begin
    perform
        auth.has_permission(_user_id, _correlation_id, 'authentication.get_users_groups_and_permissions', _tenant_id);

    -- outside tenant 1 only a member of the tenant, and only that tenant's part (D-20)
    if _tenant_id <> 1 and not exists(select
                                      from auth.tenant_memberships tm
                                      where tm.tenant_id = _tenant_id
                                        and tm.user_id = _target_user_id) then
        perform error.raise_33001(_target_user_id);
    end if;

    return query
        select up.__tenant_id
             , up.__tenant_uuid
             , up.__groups
             , up.__permissions
             , up.__short_code_permissions
        from unsecure.recalculate_user_permissions(_requested_by
                 , _target_user_id, case when _tenant_id = 1 then null else _tenant_id end) up
        where _tenant_id = 1
           or up.__tenant_id = _tenant_id;
end;
$$;

-- B-09
create or replace function auth.get_user_available_tenants(_user_id bigint, _correlation_id text, _target_user_id bigint,
                                                           _tenant_id integer default 1)
    returns table
            (
                __tenant_id          integer,
                __tenant_uuid        text,
                __tenant_code        text,
                __tenant_title       text,
                __tenant_is_default  boolean,
                __is_platform_access boolean
            )
    language plpgsql
as
$$
declare
    __necessary_permission_code text := 'users.get_available_tenants';
begin
    if _user_id <> _target_user_id and not auth.has_permission(_user_id, _correlation_id, __necessary_permission_code, 1)  -- global user data: permission in tenant 1 (D-20)
    then
        perform internal.throw_no_permission(_user_id, __necessary_permission_code);
    end if;

    -- tenants the user is a member of (D-03), then the ones they support through a platform group
    return query
        select t.tenant_id
             , t.uuid::text
             , t.code
             , t.title
             , t.is_default
             , not exists(select
                          from auth.tenant_memberships tm
                          where tm.tenant_id = t.tenant_id
                            and tm.user_id = _target_user_id)
        from auth.tenant t
        where t.deleted_at is null
          and (exists(select
                      from auth.tenant_memberships tm
                      where tm.tenant_id = t.tenant_id
                        and tm.user_id = _target_user_id)
            or exists(select
                      from auth.platform_access pa
                      where pa.tenant_id = t.tenant_id
                        and pa.user_id = _target_user_id))
        order by t.title;
end;
$$;

-- B-09
create or replace function auth.get_user_last_selected_tenant(_user_id bigint, _correlation_id text, _target_user_id bigint, _tenant_id integer DEFAULT 1)
    returns TABLE(__tenant_id integer, __tenant_uuid text, __tenant_code text, __tenant_title text)
    stable
    rows 1
    language plpgsql
as
$$
begin
    if _user_id <> _target_user_id
    then
        perform auth.has_permission(_user_id, _correlation_id, 'users.get_data', 1);  -- global user data: permission in tenant 1 (D-20)
    end if;

    return query
        select t.tenant_id
             , t.uuid::text
             , t.code
             , t.title
        from auth.user_info ui
                 inner join auth.tenant t on ui.last_selected_tenant_id = t.tenant_id
        where ui.user_id = _target_user_id
          and ui.last_selected_tenant_id is not null;
end;
$$;

-- B-09
create or replace function auth.get_user_preferences(_user_id bigint, _correlation_id text, _target_user_id bigint,
    _tenant_id integer default 1)
    returns TABLE(__value text)
    stable
    rows 1
    language plpgsql
as
$$
begin
    if _user_id <> _target_user_id
    then
        perform auth.has_permission(_user_id, _correlation_id, 'users.get_data', 1);  -- global user data: permission in tenant 1 (D-20)
    end if;

    return query
        select user_preferences::text
        from auth.user_info
        where user_id = _target_user_id;
end;
$$;

-- B-09
create or replace function auth.get_user_identity(_user_id bigint, _correlation_id text, _target_user_id bigint, _provider_code text,
    _tenant_id integer default 1)
    returns TABLE(__user_identity_id bigint, __provider_code text, __uid text, __user_id bigint, __provider_groups text[], __provider_roles text[], __user_data jsonb, __is_verified boolean)
    language plpgsql
as
$$
begin
	if _user_id <> _target_user_id then
		perform auth.has_permission(_user_id, _correlation_id, 'users.get_user_identity', 1);  -- global user data: permission in tenant 1 (D-20)
	end if;

	return query
		select uid.user_identity_id
				 , uid.provider_code
				 , uid.uid
				 , uid.user_id
				 , uid.provider_groups
				 , uid.provider_roles
				 , uid.user_data
				 , uid.is_verified
		from auth.user_identity uid
		where user_id = _target_user_id
			and provider_code = _provider_code;
end;
$$;

-- B-09
create or replace function auth.get_user_identity_by_email(_user_id bigint, _correlation_id text, _email text, _provider_code text,
    _tenant_id integer default 1)
    returns TABLE(__user_identity_id bigint, __provider_code text, __uid text, __user_id bigint, __provider_groups text[], __provider_roles text[], __user_data jsonb, __is_verified boolean)
    language plpgsql
as
$$
begin
	perform
		auth.has_permission(_user_id, _correlation_id, 'users.get_user_identity', 1);  -- global user data: permission in tenant 1 (D-20)

	return query
		select uid.user_identity_id
				 , uid.provider_code
				 , uid.uid
				 , uid.user_id
				 , uid.provider_groups
				 , uid.provider_roles
				 , uid.user_data
				 , uid.is_verified
		from auth.user_info ui
					 inner join auth.user_identity uid on ui.user_id = uid.user_id
		where ui.email = _email
			and uid.provider_code = _provider_code;
end;
$$;

-- B-09
create or replace function auth.get_mfa_status(
    _user_id         bigint,
    _correlation_id  text,
    _target_user_id  bigint,
    _tenant_id       integer default 1
) returns table (
    __user_mfa_id             bigint,
    __mfa_type_code           text,
    __is_enabled              boolean,
    __is_confirmed            boolean,
    __enrolled_at             timestamp with time zone,
    __confirmed_at            timestamp with time zone,
    __recovery_codes_remaining int
)
    language plpgsql
as
$$
begin
    if _user_id <> _target_user_id then
        perform auth.has_permission(_user_id, _correlation_id, 'mfa.get_mfa_status', 1);  -- global user data: permission in tenant 1 (D-20)
    end if;

    return query
        select um.user_mfa_id,
               um.mfa_type_code,
               um.is_enabled,
               um.is_confirmed,
               um.enrolled_at,
               um.confirmed_at,
               coalesce(array_length(um.recovery_codes, 1), 0)
        from auth.user_mfa um
        where um.user_id = _target_user_id;
end;
$$;

-- B-12
create or replace function auth.get_user_by_provider_oid(_user_id bigint, _correlation_id text, _provider_oid text)
    returns TABLE(__user_id bigint, __code text, __uuid text, __username text, __email text, __display_name text)
    language plpgsql
as
$$
begin
	perform auth.has_permission(_user_id, _correlation_id, 'users.get_user_identity', 1);  -- global user data: permission in tenant 1 (D-20)

	return query
		select ui.user_id
				 , code
				 , uuid::text
				 , username
				 , email
				 , display_name
		from auth.user_identity uid
			left join auth.user_info ui on ui.user_id = uid.user_id
		where uid.provider_oid = _provider_oid;
end;
$$;

-- B-12
create or replace function auth.create_user_event(_created_by text, _user_id bigint, _correlation_id text, _event_type_code text, _target_user_id bigint, _request_context jsonb DEFAULT NULL::jsonb, _event_data jsonb DEFAULT NULL::jsonb, _target_user_oid text DEFAULT NULL::text, _target_username text DEFAULT NULL::text)
    returns TABLE(___user_event_id bigint)
    language plpgsql
as
$$
begin
	-- events about yourself are free; about someone else need the permission in tenant 1 (B-12)
	if _target_user_id is not null and _target_user_id <> _user_id then
		perform auth.has_permission(_user_id, _correlation_id, 'authentication.create_auth_event', 1);
	end if;

	return query
		select __user_event_id
		from unsecure.create_user_event(_created_by, _user_id, _correlation_id, _event_type_code,
																		_target_user_id, _request_context,
																		_event_data, _target_user_oid, _target_username);
end;
$$;

-- B-12
create or replace function unsecure.update_user_info_basic_data(_updated_by text, _user_id bigint, _correlation_id text, _target_user_id bigint, _username text, _display_name text, _email text DEFAULT NULL::text)
    returns TABLE(__user_info_id bigint)
    language plpgsql
as
$$
begin
	update auth.user_info
	set updated_at        = now(),
			updated_by        = _updated_by,
			username          = trim(lower(_username)),
			original_username = _username,
			display_name      = _display_name,
			email             = lower(trim(_email)),
			original_email    = _email
	where user_id = _target_user_id;

	perform unsecure.create_user_event(_updated_by, _user_id, _correlation_id, 'update_user_info', _target_user_id);

	perform public.create_journal_message_for_entity(_updated_by, _user_id, _correlation_id
			, 10002  -- user_updated
			, 'user', _target_user_id
			, jsonb_build_object('username', _username, 'display_name', _display_name, 'email', _email)
			, 1);
end;
$$;

select *
from public.stop_version_update('2.27', _component := 'postgresql_permissionmodel');
