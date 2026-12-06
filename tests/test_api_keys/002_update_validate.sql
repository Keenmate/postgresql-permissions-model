-- ============================================================================
-- denial: update_api_key
-- ============================================================================
select pg_temp.expect_raises('select auth.update_api_key(''ak_test'', {ak_none}, ''ak-test-upd-deny'', {key1_id}
        , ''Hijacked'', null, null, null, {a})'
    , '32001', 'caller without api_keys.update_api_key cannot update a key');

select pg_temp.expect_raises('select auth.update_api_key(''ak_test'', {admin_b}, ''ak-test-upd-deny-b'', {key1_id}
        , ''Hijacked'', null, null, null, {b})'
    , '30007', 'tenant-b admin cannot update tenant a''s key');

select pg_temp.expect_eq(
    (select ak.title from auth.api_key ak where ak.api_key_id = pg_temp.ctx_int('key1_id'))
    , 'Test Key 1', 'title unchanged by the denied updates');

-- ============================================================================
-- update_api_key modifies title, description, expire_at, notification_email
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('id', r.__api_key_id, 'title', r.__title, 'description', r.__description
                             , 'email', r.__notification_email, 'expire_at', r.__expire_at)
     from auth.update_api_key('ak_test', pg_temp.ctx_bigint('admin'), 'ak-test-upd', pg_temp.ctx_int('key1_id')
         , 'Updated Title', 'Updated description', '2027-12-31 23:59:59+00'::timestamptz, 'notify@test.com', pg_temp.ctx_int('a')) r)
    , jsonb_build_object('id', pg_temp.ctx_int('key1_id'), 'title', 'Updated Title', 'description', 'Updated description'
                       , 'email', 'notify@test.com', 'expire_at', '2027-12-31 23:59:59+00'::timestamptz)
    , 'update_api_key returned updated fields');

-- ============================================================================
-- update_api_key journals event 14002
-- ============================================================================
select pg_temp.expect_eq(
    (select j.data_payload ->> 'api_key_title'
     from public.journal j
     where j.event_id = 14002
       and j.correlation_id = 'ak-test-upd'
       and (j.keys ->> 'api_key')::int = pg_temp.ctx_int('key1_id'))
    , 'Updated Title', 'journal entry found');

-- ============================================================================
-- create_api_key_validation_attempt succeeds with correct key+secret
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('event_id', r.__event_id, 'user', r.__user_id, 'username', r.__username)
     from auth.create_api_key_validation_attempt('ak_test', pg_temp.ctx_bigint('admin'), 'ak-test-val'
         , pg_temp.ctx_get('key1_key'), pg_temp.ctx_get('key1_secret'), _tenant_id := pg_temp.ctx_int('a')) r)
    , (select jsonb_build_object('event_id', 14010, 'user', ui.user_id, 'username', ui.username)
       from auth.user_info ui
       where ui.code = 'api_key_' || pg_temp.ctx_get('key1_key'))
    , 'validation returned 14010 and the key''s technical user');

select pg_temp.expect_raises('select * from auth.create_api_key_validation_attempt(''ak_test'', {ak_none}, ''ak-test-val-deny''
        , ''{key1_key}'', ''{key1_secret}'', _tenant_id := {a})'
    , '32001', 'caller without api_keys.validate_api_key cannot validate a key');

-- tenant b's validator does not find tenant a's key
select pg_temp.expect_eq(
    (select jsonb_build_object('event_id', r.__event_id, 'user', r.__user_id)
     from auth.create_api_key_validation_attempt('ak_test', pg_temp.ctx_bigint('admin_b'), 'ak-test-val-b'
         , pg_temp.ctx_get('key1_key'), pg_temp.ctx_get('key1_secret'), _tenant_id := pg_temp.ctx_int('b')) r)
    , jsonb_build_object('event_id', 30001, 'user', null::bigint)
    , 'tenant a''s key does not validate in tenant b');

-- ============================================================================
-- wrong secret returns outcome 30001 and persists apikey_validation_failed
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('bad', (select to_jsonb(r)
                                    from auth.create_api_key_validation_attempt('ak_test', pg_temp.ctx_bigint('admin'), 'ak-test-val-bad'
                                        , pg_temp.ctx_get('key1_key'), 'wrong-secret-value', _tenant_id := pg_temp.ctx_int('a')) r));
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('event_id', (pg_temp.ctx_jsonb('bad') ->> '__event_id')::int
                     , 'user_id', pg_temp.ctx_jsonb('bad') -> '__user_id'
                     , 'persisted', exists(select from auth.user_event
                                           where user_event_id = (pg_temp.ctx_jsonb('bad') ->> '__user_event_id')::bigint
                                             and event_type_code = 'apikey_validation_failed'))
    , jsonb_build_object('event_id', 30001, 'user_id', 'null'::jsonb, 'persisted', true)
    , 'wrong secret returned 30001, failure persisted');

-- ============================================================================
-- update_api_key_secret rotates secret and old secret fails validation
-- ============================================================================
select pg_temp.expect_raises('select auth.update_api_key_secret(''ak_test'', {ak_none}, ''ak-test-rotate-deny'', {key1_id}, _tenant_id := {a})'
    , '32001', 'caller without api_keys.update_api_secret cannot rotate a secret');

select pg_temp.expect_raises('select auth.update_api_key_secret(''ak_test'', {admin_b}, ''ak-test-rotate-deny-b'', {key1_id}, _tenant_id := {b})'
    , '30007', 'tenant-b admin cannot rotate tenant a''s secret');

do $$
begin
    perform pg_temp.ctx_set('new_secret'
        , (select r.__api_secret
           from auth.update_api_key_secret('ak_test', pg_temp.ctx_bigint('admin'), 'ak-test-rotate', pg_temp.ctx_int('key1_id')
               , _tenant_id := pg_temp.ctx_int('a')) r));
end $$;

do $$
declare
    __new_user_id bigint;
    __old_user_id bigint;
    __old_event_id int;
begin
    select r.__user_id
    from auth.create_api_key_validation_attempt('ak_test', pg_temp.ctx_bigint('admin'), 'ak-test-val-new'
        , pg_temp.ctx_get('key1_key'), pg_temp.ctx_get('new_secret'), _tenant_id := pg_temp.ctx_int('a')) r
    into __new_user_id;

    select r.__user_id, r.__event_id
    from auth.create_api_key_validation_attempt('ak_test', pg_temp.ctx_bigint('admin'), 'ak-test-val-old'
        , pg_temp.ctx_get('key1_key'), pg_temp.ctx_get('key1_secret'), _tenant_id := pg_temp.ctx_int('a')) r
    into __old_user_id, __old_event_id;

    perform pg_temp.expect_eq(
        jsonb_build_object('new_secret_set', nullif(pg_temp.ctx_get('new_secret'), '') is not null
                         , 'secret_changed', pg_temp.ctx_get('new_secret') is distinct from pg_temp.ctx_get('key1_secret')
                         , 'new_user', __new_user_id
                         , 'old_event_id', __old_event_id, 'old_user_id', __old_user_id)
        , jsonb_build_object('new_secret_set', true, 'secret_changed', true
                           , 'new_user', (select ui.user_id from auth.user_info ui where ui.code = 'api_key_' || pg_temp.ctx_get('key1_key'))
                           , 'old_event_id', 30001, 'old_user_id', null::bigint)
        , 'secret rotated, new works, old fails');
end $$;
