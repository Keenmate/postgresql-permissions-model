-- ============================================================================
-- update_api_key modifies title, description, expire_at, notification_email
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('title', r.__title, 'description', r.__description, 'email', r.__notification_email
                             , 'has_expire_at', r.__expire_at is not null)
     from auth.update_api_key('ak_test', pg_temp.ctx_bigint('admin'), 'ak-test-upd', pg_temp.ctx_int('key1_id')
         , 'Updated Title', 'Updated description', '2027-12-31 23:59:59+00'::timestamptz, 'notify@test.com', 1) r)
    , jsonb_build_object('title', 'Updated Title', 'description', 'Updated description', 'email', 'notify@test.com'
                       , 'has_expire_at', true)
    , 'update_api_key returned updated fields');

-- ============================================================================
-- update_api_key journals event 14002
-- ============================================================================
select pg_temp.expect_eq(
    (select j.data_payload ->> 'api_key_title'
     from public.journal j
     where j.event_id = 14002
       and j.created_by = 'ak_test'
       and j.correlation_id = 'ak-test-upd'
     order by j.created_at desc
     limit 1)
    , 'Updated Title', 'journal entry found');

-- ============================================================================
-- create_api_key_validation_attempt succeeds with correct key+secret
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('event_id', r.__event_id, 'has_user', r.__user_id is not null, 'has_username', r.__username is not null)
     from auth.create_api_key_validation_attempt('ak_test', pg_temp.ctx_bigint('admin'), 'ak-test-val'
         , pg_temp.ctx_get('key1_key'), pg_temp.ctx_get('key1_secret'), _tenant_id := 1) r)
    , jsonb_build_object('event_id', 14010, 'has_user', true, 'has_username', true)
    , 'validation returned 14010 and the user');

-- ============================================================================
-- wrong secret returns outcome 30001 and persists apikey_validation_failed
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('bad', (select to_jsonb(r)
                                    from auth.create_api_key_validation_attempt('ak_test', pg_temp.ctx_bigint('admin'), 'ak-test-val-bad'
                                        , pg_temp.ctx_get('key1_key'), 'wrong-secret-value', _tenant_id := 1) r));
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
do $$
begin
    perform pg_temp.ctx_set('new_secret'
        , (select r.__api_secret
           from auth.update_api_key_secret('ak_test', pg_temp.ctx_bigint('admin'), 'ak-test-rotate', pg_temp.ctx_int('key1_id'), _tenant_id := 1) r));
end $$;

do $$
declare
    __new_user_id bigint;
    __old_user_id bigint;
    __old_event_id int;
begin
    select r.__user_id
    from auth.create_api_key_validation_attempt('ak_test', pg_temp.ctx_bigint('admin'), 'ak-test-val-new'
        , pg_temp.ctx_get('key1_key'), pg_temp.ctx_get('new_secret'), _tenant_id := 1) r
    into __new_user_id;

    select r.__user_id, r.__event_id
    from auth.create_api_key_validation_attempt('ak_test', pg_temp.ctx_bigint('admin'), 'ak-test-val-old'
        , pg_temp.ctx_get('key1_key'), pg_temp.ctx_get('key1_secret'), _tenant_id := 1) r
    into __old_user_id, __old_event_id;

    perform pg_temp.expect_eq(
        jsonb_build_object('new_secret_set', nullif(pg_temp.ctx_get('new_secret'), '') is not null
                         , 'secret_changed', pg_temp.ctx_get('new_secret') is distinct from pg_temp.ctx_get('key1_secret')
                         , 'new_works', __new_user_id is not null
                         , 'old_event_id', __old_event_id, 'old_user_id', __old_user_id)
        , jsonb_build_object('new_secret_set', true, 'secret_changed', true, 'new_works', true
                           , 'old_event_id', 30001, 'old_user_id', null::bigint)
        , 'secret rotated, new works, old fails');
end $$;
