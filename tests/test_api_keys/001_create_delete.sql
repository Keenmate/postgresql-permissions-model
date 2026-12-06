-- ============================================================================
-- create_api_key returns api_key_id, api_key, and api_secret
-- ============================================================================
do $$
declare
    __r jsonb;
begin
    select to_jsonb(r)
    from auth.create_api_key('ak_test', pg_temp.ctx_bigint('admin'), 'ak-test-create', 'Test Key 1', 'Test key description'
        , null, null, _tenant_id := 1) r
    into __r;

    perform pg_temp.ctx_set('key1', __r);
    perform pg_temp.ctx_set('key1_id', __r ->> '__api_key_id');
    perform pg_temp.ctx_set('key1_key', __r ->> '__api_key');
    perform pg_temp.ctx_set('key1_secret', __r ->> '__api_secret');
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('has_key', pg_temp.ctx_jsonb('key1') ->> '__api_key' is not null
                             , 'has_secret', pg_temp.ctx_jsonb('key1') ->> '__api_secret' is not null
                             , 'title', ak.title, 'tenant_id', ak.tenant_id)
     from auth.api_key ak
     where ak.api_key_id = pg_temp.ctx_int('key1_id'))
    , jsonb_build_object('has_key', true, 'has_secret', true, 'title', 'Test Key 1', 'tenant_id', 1)
    , 'api_key created');

-- ============================================================================
-- create_api_key also creates a technical user
-- ============================================================================
select pg_temp.expect_eq(
    (select ui.user_type_code from auth.user_info ui where ui.code = 'api_key_' || pg_temp.ctx_get('key1_key'))
    , 'api', 'technical user created');

-- ============================================================================
-- create_api_key journals event 14001
-- ============================================================================
select pg_temp.expect_eq(
    (select j.data_payload ->> 'api_key_title'
     from public.journal j
     where j.event_id = 14001
       and j.created_by = 'ak_test'
       and j.correlation_id = 'ak-test-create'
     order by j.created_at desc
     limit 1)
    , 'Test Key 1', 'journal entry found');

-- ============================================================================
-- delete_api_key removes the key and its technical user, returns api_key_id
-- ============================================================================
do $$
declare
    __api_key_id int;
    __api_key    text;
begin
    select r.__api_key_id, r.__api_key
    from auth.create_api_key('ak_test', pg_temp.ctx_bigint('admin'), 'ak-test-del', 'Key To Delete', 'Will be deleted'
        , null, null, _tenant_id := 1) r
    into __api_key_id, __api_key;

    perform pg_temp.ctx_set('del_id', __api_key_id);
    perform pg_temp.ctx_set('del_key', __api_key);
    perform pg_temp.ctx_set('del_returned_id'
        , (select r.__api_key_id from auth.delete_api_key('ak_test', pg_temp.ctx_bigint('admin'), 'ak-test-del', __api_key_id, 1) r));
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('returned_id', pg_temp.ctx_get('del_returned_id')
                     , 'keys', (select count(*) from auth.api_key where api_key_id = pg_temp.ctx_int('del_id'))
                     , 'tech_users', (select count(*) from auth.user_info where code = 'api_key_' || pg_temp.ctx_get('del_key')))
    , jsonb_build_object('returned_id', pg_temp.ctx_get('del_id'), 'keys', 0, 'tech_users', 0)
    , 'api_key and technical user deleted');
