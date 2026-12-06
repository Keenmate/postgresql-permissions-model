-- ============================================================================
-- create_api_key returns api_key_id, api_key, and api_secret
-- ============================================================================
do $$
declare
    __r jsonb;
begin
    select to_jsonb(r)
    from auth.create_api_key('ak_test', pg_temp.ctx_bigint('admin'), 'ak-test-create', 'Test Key 1', 'Test key description'
        , null, null, _tenant_id := pg_temp.ctx_int('a')) r
    into __r;

    perform pg_temp.ctx_set('key1', __r);
    perform pg_temp.ctx_set('key1_id', __r ->> '__api_key_id');
    perform pg_temp.ctx_set('key1_key', __r ->> '__api_key');
    perform pg_temp.ctx_set('key1_secret', __r ->> '__api_secret');
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('key', ak.api_key, 'has_secret', nullif(pg_temp.ctx_get('key1_secret'), '') is not null
                             , 'title', ak.title, 'description', ak.description, 'tenant_id', ak.tenant_id, 'key_type', ak.key_type)
     from auth.api_key ak
     where ak.api_key_id = pg_temp.ctx_int('key1_id'))
    , jsonb_build_object('key', pg_temp.ctx_get('key1_key'), 'has_secret', true, 'title', 'Test Key 1'
                       , 'description', 'Test key description', 'tenant_id', pg_temp.ctx_int('a'), 'key_type', 'inbound')
    , 'api_key created');

-- ============================================================================
-- create_api_key also creates a technical user
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_agg(ui.user_type_code) from auth.user_info ui where ui.code = 'api_key_' || pg_temp.ctx_get('key1_key'))
    , jsonb_build_array('api'), 'technical user created');

-- ============================================================================
-- create_api_key journals event 14001
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('title', j.data_payload ->> 'api_key_title', 'tenant', j.tenant_id)
     from public.journal j
     where j.event_id = 14001
       and j.correlation_id = 'ak-test-create'
       and (j.keys ->> 'api_key')::int = pg_temp.ctx_int('key1_id'))
    , jsonb_build_object('title', 'Test Key 1', 'tenant', pg_temp.ctx_int('a')), 'journal entry found');

-- ============================================================================
-- denial: create needs api_keys.create_api_key in the key's tenant
-- ============================================================================
select pg_temp.expect_raises('select auth.create_api_key(''ak_test'', {ak_none}, ''ak-test-deny'', ''Denied Key'', null, null, null
        , _tenant_id := {a})'
    , '32001', 'caller without api_keys.create_api_key cannot create a key');

select pg_temp.expect_raises('select auth.create_api_key(''ak_test'', {admin_b}, ''ak-test-deny-b'', ''Denied Key'', null, null, null
        , _tenant_id := {a})'
    , '32001', 'tenant-b admin cannot create a key in tenant a');

select pg_temp.expect_false(exists(select from auth.api_key ak where ak.title = 'Denied Key')
    , 'no key created by the denied calls');

-- ============================================================================
-- delete_api_key removes the key and its technical user, returns api_key_id
-- ============================================================================
do $$
declare
    __api_key_id int;
    __api_key    text;
begin
    select r.__api_key_id, r.__api_key
    from auth.create_api_key('ak_test', pg_temp.ctx_bigint('admin'), 'ak-test-del-create', 'Key To Delete', 'Will be deleted'
        , null, null, _tenant_id := pg_temp.ctx_int('a')) r
    into __api_key_id, __api_key;

    perform pg_temp.ctx_set('del_id', __api_key_id);
    perform pg_temp.ctx_set('del_key', __api_key);
end $$;

select pg_temp.expect_raises('select auth.delete_api_key(''ak_test'', {ak_none}, ''ak-test-del-deny'', {del_id}, {a})'
    , '32001', 'caller without api_keys.delete_api_key cannot delete a key');

select pg_temp.expect_raises('select auth.delete_api_key(''ak_test'', {admin_b}, ''ak-test-del-deny-b'', {del_id}, {b})'
    , '30007', 'tenant-b admin cannot delete tenant a''s key');

select pg_temp.expect_eq(
    jsonb_build_object('keys', (select count(*) from auth.api_key where api_key_id = pg_temp.ctx_int('del_id'))
                     , 'tech_users', (select count(*) from auth.user_info where code = 'api_key_' || pg_temp.ctx_get('del_key')))
    , jsonb_build_object('keys', 1, 'tech_users', 1)
    , 'key and technical user kept after the denied deletes');

do $$
begin
    perform pg_temp.ctx_set('del_returned_id'
        , (select r.__api_key_id
           from auth.delete_api_key('ak_test', pg_temp.ctx_bigint('admin'), 'ak-test-del', pg_temp.ctx_int('del_id'), pg_temp.ctx_int('a')) r));
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('returned_id', pg_temp.ctx_get('del_returned_id')
                     , 'keys', (select count(*) from auth.api_key where api_key_id = pg_temp.ctx_int('del_id'))
                     , 'tech_users', (select count(*) from auth.user_info where code = 'api_key_' || pg_temp.ctx_get('del_key')))
    , jsonb_build_object('returned_id', pg_temp.ctx_get('del_id'), 'keys', 0, 'tech_users', 0)
    , 'api_key and technical user deleted');

select pg_temp.expect_eq(
    (select count(*)::int
     from public.journal j
     where j.event_id = 14003
       and j.correlation_id = 'ak-test-del'
       and (j.keys ->> 'api_key')::int = pg_temp.ctx_int('del_id'))
    , 1, 'delete journaled once for the key');
