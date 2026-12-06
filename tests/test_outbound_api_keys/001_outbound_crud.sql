-- every call runs as user 1 in tenant 1 (as in the original suite)

-- ============================================================================
-- create_outbound_api_key returns valid api_key_id and service_code
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('r', (select to_jsonb(r)
                                  from auth.create_outbound_api_key('oak_test', 1, 'oak-corr-1'
                                      , 'Test Outbound Key 1', 'First outbound key', 'oaksvc_alpha', '\xDEADBEEF'::bytea
                                      , 'https://api.alpha.example.com', '{"header": "X-Api-Key"}'::jsonb, null
                                      , 'notify@test.com') r));
    perform pg_temp.ctx_set('key1', pg_temp.ctx_jsonb('r') ->> '__api_key_id');
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('has_id', pg_temp.ctx_jsonb('r') ->> '__api_key_id' is not null
                             , 'returned_service', pg_temp.ctx_jsonb('r') ->> '__service_code'
                             , 'key_type', ak.key_type, 'service_code', ak.service_code
                             , 'secret_ok', ak.encrypted_secret = '\xDEADBEEF'::bytea)
     from auth.api_key ak
     where ak.api_key_id = pg_temp.ctx_int('key1'))
    , jsonb_build_object('has_id', true, 'returned_service', 'oaksvc_alpha', 'key_type', 'outbound'
                       , 'service_code', 'oaksvc_alpha', 'secret_ok', true)
    , 'outbound key created');

-- ============================================================================
-- create_outbound_api_key journals event 14001 with key_type=outbound
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('api_key', (j.keys ->> 'api_key')::int, 'key_type', j.data_payload ->> 'key_type'
                             , 'service_code', j.data_payload ->> 'service_code')
     from public.journal j
     where j.event_id = 14001
       and j.created_by = 'oak_test'
       and j.correlation_id = 'oak-corr-1'
     order by j.created_at desc
     limit 1)
    , jsonb_build_object('api_key', pg_temp.ctx_int('key1'), 'key_type', 'outbound', 'service_code', 'oaksvc_alpha')
    , 'create journal entry correct');

-- ============================================================================
-- create_outbound_api_key rejects null service_code / null encrypted_secret
-- ============================================================================
select pg_temp.expect_raises('select auth.create_outbound_api_key(''oak_test'', 1, ''oak-corr-err1'', ''Bad Key'', ''Missing service code''
        , null, ''\xABCD''::bytea)'
    , '22023', 'correctly rejected null service_code');

select pg_temp.expect_raises('select auth.create_outbound_api_key(''oak_test'', 1, ''oak-corr-err2'', ''Bad Key'', ''Missing secret''
        , ''oaksvc_nosecret'', null)'
    , '22023', 'correctly rejected null encrypted_secret');

-- ============================================================================
-- get_outbound_api_key / get_outbound_api_key_by_id
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('id', r.__api_key_id, 'title', r.__title, 'url', r.__service_url
                             , 'header', r.__extra_data ->> 'header')
     from auth.get_outbound_api_key(1, 'oak-corr-get1', 'oaksvc_alpha') r)
    , jsonb_build_object('id', pg_temp.ctx_int('key1'), 'title', 'Test Outbound Key 1'
                       , 'url', 'https://api.alpha.example.com', 'header', 'X-Api-Key')
    , 'get by service_code returned correct data');

select pg_temp.expect_eq(
    (select jsonb_build_object('has_id', r.__api_key_id is not null, 'service', r.__service_code
                             , 'email', r.__notification_email)
     from auth.get_outbound_api_key_by_id(1, 'oak-corr-get2', pg_temp.ctx_int('key1')) r)
    , jsonb_build_object('has_id', true, 'service', 'oaksvc_alpha', 'email', 'notify@test.com')
    , 'get by id returned correct data');

-- ============================================================================
-- get_outbound_api_key_secret / get_outbound_api_key_secret_by_id
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('has_id', r.__api_key_id is not null, 'secret_ok', r.__encrypted_secret = '\xDEADBEEF'::bytea
                             , 'service', r.__service_code)
     from auth.get_outbound_api_key_secret('oak_test', 1, 'oak-corr-secret1', 'oaksvc_alpha') r)
    , jsonb_build_object('has_id', true, 'secret_ok', true, 'service', 'oaksvc_alpha')
    , 'secret retrieved');

select pg_temp.expect_eq(
    (select jsonb_build_object('has_id', r.__api_key_id is not null, 'secret_ok', r.__encrypted_secret = '\xDEADBEEF'::bytea)
     from auth.get_outbound_api_key_secret_by_id('oak_test', 1, 'oak-corr-secret2', pg_temp.ctx_int('key1')) r)
    , jsonb_build_object('has_id', true, 'secret_ok', true)
    , 'secret by id retrieved');

-- ============================================================================
-- update_outbound_api_key modifies title, description, service_url
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('r', (select to_jsonb(r)
                                  from auth.update_outbound_api_key('oak_test', 1, 'oak-corr-upd1', pg_temp.ctx_int('key1')
                                      , 'Updated Outbound Key 1', 'Updated description', 'https://api.alpha-v2.example.com'
                                      , '{"header": "Authorization"}'::jsonb, null, 'updated@test.com') r));
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('title', r ->> '__title', 'desc', r ->> '__description', 'url', r ->> '__service_url'
                             , 'header', r -> '__extra_data' ->> 'header')
     from pg_temp.ctx_jsonb('r') r)
    , jsonb_build_object('title', 'Updated Outbound Key 1', 'desc', 'Updated description'
                       , 'url', 'https://api.alpha-v2.example.com', 'header', 'Authorization')
    , 'outbound key updated');

select pg_temp.expect_eq(
    (select jsonb_build_object('key_type', j.data_payload ->> 'key_type', 'title', j.data_payload ->> 'api_key_title')
     from public.journal j
     where j.event_id = 14002
       and j.created_by = 'oak_test'
       and j.correlation_id = 'oak-corr-upd1'
     order by j.created_at desc
     limit 1)
    , jsonb_build_object('key_type', 'outbound', 'title', 'Updated Outbound Key 1')
    , 'update journal entry correct');

-- ============================================================================
-- update_outbound_api_key_secret rotates encrypted secret
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('r', (select to_jsonb(r)
                                  from auth.update_outbound_api_key_secret('oak_test', 1, 'oak-corr-rot1', pg_temp.ctx_int('key1')
                                      , '\xCAFEBABE'::bytea) r));
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('has_id', pg_temp.ctx_jsonb('r') ->> '__api_key_id' is not null
                             , 'service', pg_temp.ctx_jsonb('r') ->> '__service_code'
                             , 'secret_ok', (select ak.encrypted_secret = '\xCAFEBABE'::bytea
                                             from auth.api_key ak
                                             where ak.api_key_id = (pg_temp.ctx_jsonb('r') ->> '__api_key_id')::int)))
    , jsonb_build_object('has_id', true, 'service', 'oaksvc_alpha', 'secret_ok', true)
    , 'secret rotated');

select pg_temp.expect_raises('select auth.update_outbound_api_key_secret(''oak_test'', 1, ''oak-corr-rot-err'', {key1}, null)'
    , '22023', 'correctly rejected null secret');

select pg_temp.expect_eq(
    (select jsonb_build_object('action', j.data_payload ->> 'action', 'key_type', j.data_payload ->> 'key_type'
                             , 'service_code', j.data_payload ->> 'service_code')
     from public.journal j
     where j.event_id = 14002
       and j.created_by = 'oak_test'
       and j.correlation_id = 'oak-corr-rot1'
     order by j.created_at desc
     limit 1)
    , jsonb_build_object('action', 'secret_rotated', 'key_type', 'outbound', 'service_code', 'oaksvc_alpha')
    , 'rotation journal correct');

-- ============================================================================
-- delete_outbound_api_key removes the key (second key)
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('key2', (select r.__api_key_id
                                     from auth.create_outbound_api_key('oak_test', 1, 'oak-corr-2'
                                         , 'Test Outbound Key 2', 'Second key for delete', 'oaksvc_beta', '\xBEEFCAFE'::bytea) r));
end $$;

select pg_temp.expect_true(nullif(pg_temp.ctx_get('key2'), '') is not null, 'second outbound key created');

do $$
begin
    perform pg_temp.ctx_set('r', (select to_jsonb(r)
                                  from auth.delete_outbound_api_key('oak_test', 1, 'oak-corr-del1', pg_temp.ctx_int('key2')) r));
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('has_id', pg_temp.ctx_jsonb('r') ->> '__api_key_id' is not null
                     , 'service', pg_temp.ctx_jsonb('r') ->> '__service_code'
                     , 'rows_left', (select count(*) from auth.api_key where api_key_id = pg_temp.ctx_int('key2')))
    , jsonb_build_object('has_id', true, 'service', 'oaksvc_beta', 'rows_left', 0)
    , 'key deleted');

select pg_temp.expect_eq(
    (select jsonb_build_object('key_type', j.data_payload ->> 'key_type', 'service_code', j.data_payload ->> 'service_code')
     from public.journal j
     where j.event_id = 14003
       and j.created_by = 'oak_test'
       and j.correlation_id = 'oak-corr-del1'
     order by j.created_at desc
     limit 1)
    , jsonb_build_object('key_type', 'outbound', 'service_code', 'oaksvc_beta')
    , 'delete journal correct');

-- ============================================================================
-- delete / update secret raise for a non-existent key
-- ============================================================================
select pg_temp.expect_raises('select auth.delete_outbound_api_key(''oak_test'', 1, ''oak-corr-del-err'', 999999)'
    , '02000', 'delete correctly raised not found');

select pg_temp.expect_raises('select auth.update_outbound_api_key_secret(''oak_test'', 1, ''oak-corr-rot-err2'', 999999, ''\xAAAA''::bytea)'
    , '02000', 'update secret correctly raised not found');
