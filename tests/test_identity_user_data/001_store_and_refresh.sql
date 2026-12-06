-- ============================================================================
-- first login stores _user_data on the new identity, get_user_identity returns it
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('user1', (
        select l.__user_id
        from auth.ensure_user_from_provider('iud_test', pg_temp.ctx_bigint('admin'), 'iud-1', 'iud_prov',
            'iud_uid_1', 'iud_oid_1', 'iud_user1', 'IUD User 1', 'iud_user1@test.com',
            '{"department": "Sales", "employee_id": "E-100"}') l));
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('user_data', i.__user_data, 'uid', i.__uid, 'user_id', i.__user_id)
     from auth.get_user_identity(pg_temp.ctx_bigint('admin'), 'iud-1r', pg_temp.ctx_bigint('user1'), 'iud_prov') i)
    , jsonb_build_object('user_data', '{"department": "Sales", "employee_id": "E-100"}'::jsonb, 'uid', 'iud_uid_1'
        , 'user_id', pg_temp.ctx_bigint('user1'))
    , 'identity user_data stored on first login');

-- ============================================================================
-- a later login with null _user_data keeps the stored data
-- ============================================================================
do $$ begin perform auth.ensure_user_from_provider('iud_test', pg_temp.ctx_bigint('admin'), 'iud-2', 'iud_prov',
    'iud_uid_1', 'iud_oid_1', 'iud_user1', 'IUD User 1', 'iud_user1@test.com'); end $$;

select pg_temp.expect_eq(
    (select i.__user_data
     from auth.get_user_identity(pg_temp.ctx_bigint('admin'), 'iud-2r', pg_temp.ctx_bigint('user1'), 'iud_prov') i)
    , '{"department": "Sales", "employee_id": "E-100"}'::jsonb
    , 'user_data unchanged');

-- ============================================================================
-- a later login with new _user_data replaces it and journals 10031
-- ============================================================================
do $$ begin perform auth.ensure_user_from_provider('iud_test', pg_temp.ctx_bigint('admin'), 'iud-3', 'iud_prov',
    'iud_uid_1', 'iud_oid_1', 'iud_user1', 'IUD User 1', 'iud_user1@test.com',
    '{"department": "Support", "title": "Lead"}'); end $$;

select pg_temp.expect_eq(
    (select i.__user_data
     from auth.get_user_identity(pg_temp.ctx_bigint('admin'), 'iud-3r', pg_temp.ctx_bigint('user1'), 'iud_prov') i)
    , '{"department": "Support", "title": "Lead"}'::jsonb
    , 'user_data replaced (employee_id gone)');

select pg_temp.expect_eq(
    (select jsonb_build_object('has_keys', j.data_payload -> 'user_data_keys' @> '["department", "title"]'::jsonb
                , 'provider_code', j.data_payload ->> 'provider_code')
     from public.journal j
     where j.correlation_id = 'iud-3' and j.event_id = 10031)
    , jsonb_build_object('has_keys', true, 'provider_code', 'iud_prov')
    , 'journal 10031 with user_data_keys');

-- ============================================================================
-- the same _user_data again writes no journal entry
-- ============================================================================
do $$ begin perform auth.ensure_user_from_provider('iud_test', pg_temp.ctx_bigint('admin'), 'iud-4', 'iud_prov',
    'iud_uid_1', 'iud_oid_1', 'iud_user1', 'IUD User 1', 'iud_user1@test.com',
    '{"title": "Lead", "department": "Support"}'); end $$;

select pg_temp.expect_count('select 1 from public.journal j where j.correlation_id = ''iud-4'' and j.event_id = 10031'
    , 0, 'no identity_updated entry');

-- ============================================================================
-- first login without _user_data leaves it null
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('user2', (
        select l.__user_id
        from auth.ensure_user_from_provider('iud_test', pg_temp.ctx_bigint('admin'), 'iud-5', 'iud_prov',
            'iud_uid_2', 'iud_oid_2', 'iud_user2', 'IUD User 2', 'iud_user2@test.com') l));
end $$;

do $$
declare
    __identity record;
begin
    select * into __identity
    from auth.get_user_identity(pg_temp.ctx_bigint('admin'), 'iud-5r', pg_temp.ctx_bigint('user2'), 'iud_prov');

    perform pg_temp.assert_eq(__identity.__uid, 'iud_uid_2', 'identity of iud_uid_2');
    perform pg_temp.expect_eq(__identity.__user_data, null::jsonb, 'user_data is null');
end $$;

-- ============================================================================
-- a non-object _user_data (array) is stored and does not break the login
-- ============================================================================
do $$ begin perform auth.ensure_user_from_provider('iud_test', pg_temp.ctx_bigint('admin'), 'iud-6', 'iud_prov',
    'iud_uid_1', 'iud_oid_1', 'iud_user1', 'IUD User 1', 'iud_user1@test.com', '["a", "b"]'); end $$;

select pg_temp.expect_eq(
    (select i.__user_data
     from auth.get_user_identity(pg_temp.ctx_bigint('admin'), 'iud-6r', pg_temp.ctx_bigint('user1'), 'iud_prov') i)
    , '["a", "b"]'::jsonb
    , 'array stored');
