-- every call runs as oak_admin in tenant a unless a case says otherwise

-- ============================================================================
-- create_outbound_api_key returns valid api_key_id and service_code
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('r', (select to_jsonb(r)
                                  from auth.create_outbound_api_key('oak_test', pg_temp.ctx_bigint('oak_admin'), 'oak-corr-1'
                                      , 'Test Outbound Key 1', 'First outbound key', 'oaksvc_alpha', '\xDEADBEEF'::bytea
                                      , 'https://api.alpha.example.com', '{"header": "X-Api-Key"}'::jsonb, null
                                      , 'notify@test.com', _tenant_id := pg_temp.ctx_int('a')) r));
    perform pg_temp.ctx_set('key1', pg_temp.ctx_jsonb('r') ->> '__api_key_id');
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('returned_service', pg_temp.ctx_jsonb('r') ->> '__service_code'
                             , 'returned_key', pg_temp.ctx_jsonb('r') ->> '__api_key'
                             , 'key_type', ak.key_type, 'service_code', ak.service_code, 'tenant', ak.tenant_id
                             , 'secret_ok', ak.encrypted_secret = '\xDEADBEEF'::bytea)
     from auth.api_key ak
     where ak.api_key_id = pg_temp.ctx_int('key1'))
    , jsonb_build_object('returned_service', 'oaksvc_alpha'
                       , 'returned_key', (select ak.api_key from auth.api_key ak where ak.api_key_id = pg_temp.ctx_int('key1'))
                       , 'key_type', 'outbound', 'service_code', 'oaksvc_alpha', 'tenant', pg_temp.ctx_int('a')
                       , 'secret_ok', true)
    , 'outbound key created');

-- ============================================================================
-- create_outbound_api_key journals event 14001 with key_type=outbound
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('api_key', (j.keys ->> 'api_key')::int, 'key_type', j.data_payload ->> 'key_type'
                             , 'service_code', j.data_payload ->> 'service_code', 'tenant', j.tenant_id)
     from public.journal j
     where j.event_id = 14001
       and j.created_by = 'oak_test'
       and j.correlation_id = 'oak-corr-1'
     order by j.created_at desc
     limit 1)
    , jsonb_build_object('api_key', pg_temp.ctx_int('key1'), 'key_type', 'outbound', 'service_code', 'oaksvc_alpha'
                       , 'tenant', pg_temp.ctx_int('a'))
    , 'create journal entry correct');

-- ============================================================================
-- create_outbound_api_key rejects null service_code / null encrypted_secret
-- ============================================================================
select pg_temp.expect_raises('select auth.create_outbound_api_key(''oak_test'', {oak_admin}, ''oak-corr-err1'', ''Bad Key'', ''Missing service code''
        , null, ''\xABCD''::bytea, _tenant_id := {a})'
    , '22023', 'correctly rejected null service_code');

select pg_temp.expect_raises('select auth.create_outbound_api_key(''oak_test'', {oak_admin}, ''oak-corr-err2'', ''Bad Key'', ''Missing secret''
        , ''oaksvc_nosecret'', null, _tenant_id := {a})'
    , '22023', 'correctly rejected null encrypted_secret');

-- ============================================================================
-- denial: create needs api_keys.create_api_key in the key's tenant
-- ============================================================================
select pg_temp.expect_raises('select auth.create_outbound_api_key(''oak_test'', {oak_reader}, ''oak-corr-deny1'', ''Denied'', null
        , ''oaksvc_denied'', ''\xABCD''::bytea, _tenant_id := {a})'
    , '32001', 'caller without api_keys.create_api_key cannot create an outbound key');

select pg_temp.expect_raises('select auth.create_outbound_api_key(''oak_test'', {admin_b}, ''oak-corr-deny2'', ''Denied'', null
        , ''oaksvc_denied'', ''\xABCD''::bytea, _tenant_id := {a})'
    , '32001', 'tenant-b admin cannot create an outbound key in tenant a');

select pg_temp.expect_false(exists(select from auth.api_key ak where ak.service_code = 'oaksvc_denied')
    , 'no key created by the denied calls');

-- ============================================================================
-- get_outbound_api_key / get_outbound_api_key_by_id
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('id', r.__api_key_id, 'title', r.__title, 'url', r.__service_url
                             , 'header', r.__extra_data ->> 'header')
     from auth.get_outbound_api_key(pg_temp.ctx_bigint('oak_admin'), 'oak-corr-get1', 'oaksvc_alpha', pg_temp.ctx_int('a')) r)
    , jsonb_build_object('id', pg_temp.ctx_int('key1'), 'title', 'Test Outbound Key 1'
                       , 'url', 'https://api.alpha.example.com', 'header', 'X-Api-Key')
    , 'get by service_code returned correct data');

select pg_temp.expect_eq(
    (select jsonb_build_object('id', r.__api_key_id, 'service', r.__service_code, 'title', r.__title
                             , 'description', r.__description, 'email', r.__notification_email)
     from auth.get_outbound_api_key_by_id(pg_temp.ctx_bigint('oak_admin'), 'oak-corr-get2', pg_temp.ctx_int('key1'), pg_temp.ctx_int('a')) r)
    , jsonb_build_object('id', pg_temp.ctx_int('key1'), 'service', 'oaksvc_alpha', 'title', 'Test Outbound Key 1'
                       , 'description', 'First outbound key', 'email', 'notify@test.com')
    , 'get by id returned correct data');

select pg_temp.expect_count('select * from auth.get_outbound_api_key_by_id({admin_b}, ''oak-corr-get-b'', {key1}, {b})'
    , 0, 'tenant-b admin does not get tenant a''s key by id');

select pg_temp.expect_count('select * from auth.get_outbound_api_key({admin_b}, ''oak-corr-get-b2'', ''oaksvc_alpha'', {b})'
    , 0, 'tenant-b admin does not get tenant a''s key by service code');

-- ============================================================================
-- get_outbound_api_key_secret / get_outbound_api_key_secret_by_id
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('id', r.__api_key_id, 'secret_ok', r.__encrypted_secret = '\xDEADBEEF'::bytea
                             , 'service', r.__service_code, 'url', r.__service_url)
     from auth.get_outbound_api_key_secret('oak_test', pg_temp.ctx_bigint('oak_admin'), 'oak-corr-secret1', 'oaksvc_alpha', pg_temp.ctx_int('a')) r)
    , jsonb_build_object('id', pg_temp.ctx_int('key1'), 'secret_ok', true, 'service', 'oaksvc_alpha'
                       , 'url', 'https://api.alpha.example.com')
    , 'secret retrieved');

select pg_temp.expect_eq(
    (select jsonb_build_object('id', r.__api_key_id, 'secret_ok', r.__encrypted_secret = '\xDEADBEEF'::bytea)
     from auth.get_outbound_api_key_secret_by_id('oak_test', pg_temp.ctx_bigint('oak_admin'), 'oak-corr-secret2', pg_temp.ctx_int('key1')
         , pg_temp.ctx_int('a')) r)
    , jsonb_build_object('id', pg_temp.ctx_int('key1'), 'secret_ok', true)
    , 'secret by id retrieved');

select pg_temp.expect_raises('select * from auth.get_outbound_api_key_secret(''oak_test'', {oak_reader}, ''oak-corr-secret-deny'', ''oaksvc_alpha'', {a})'
    , '32001', 'caller without api_keys.read_outbound_secret cannot read a secret');

select pg_temp.expect_count('select * from auth.get_outbound_api_key_secret_by_id(''oak_test'', {admin_b}, ''oak-corr-secret-b'', {key1}, {b})'
    , 0, 'tenant-b admin does not read tenant a''s secret by id');

-- ============================================================================
-- denial: update_outbound_api_key
-- ============================================================================
select pg_temp.expect_raises('select * from auth.update_outbound_api_key(''oak_test'', {oak_reader}, ''oak-corr-upd-deny'', {key1}
        , ''Hijacked'', null, _tenant_id := {a})'
    , '32001', 'caller without api_keys.update_api_key cannot update an outbound key');

select pg_temp.expect_count('select * from auth.update_outbound_api_key(''oak_test'', {admin_b}, ''oak-corr-upd-b'', {key1}
        , ''Hijacked'', null, _tenant_id := {b})'
    , 0, 'tenant-b admin updating tenant a''s key gets no row');

select pg_temp.expect_eq(
    (select jsonb_build_object('title', ak.title, 'url', ak.service_url)
     from auth.api_key ak
     where ak.api_key_id = pg_temp.ctx_int('key1'))
    , jsonb_build_object('title', 'Test Outbound Key 1', 'url', 'https://api.alpha.example.com')
    , 'tenant a''s key unchanged by the denied updates');

-- backlog B-06: the no-op cross-tenant update is still journaled as 14002
select pg_temp.known_issue('B-06', $q$
select pg_temp.expect_eq(
    (select count(*)::int
     from public.journal j
     where j.event_id = 14002
       and j.correlation_id = 'oak-corr-upd-b'
       and (j.keys ->> 'api_key')::int = pg_temp.ctx_int('key1'))
    , 0, 'the no-op cross-tenant update is not journaled')
$q$, 'the no-op cross-tenant update is not journaled');

-- an inbound key for the next case
do $$
begin
    perform pg_temp.ctx_set('inbound', (select r.__api_key_id
                                        from auth.create_api_key('oak_test', pg_temp.ctx_bigint('oak_admin'), 'oak-corr-inbound'
                                            , 'Inbound Key', null, null, null, _tenant_id := pg_temp.ctx_int('a')) r));
end $$;

-- backlog B-06: the return select doesn't filter key_type, so an inbound key id returns that key
select pg_temp.known_issue('B-06', $q$
select pg_temp.expect_count('select * from auth.update_outbound_api_key(''oak_test'', {oak_admin}, ''oak-corr-upd-inbound'', {inbound}
        , ''Renamed Inbound'', null, _tenant_id := {a})'
    , 0, 'update_outbound_api_key on an inbound key returns no row')
$q$, 'update_outbound_api_key on an inbound key returns no row');

-- ============================================================================
-- update_outbound_api_key modifies title, description, service_url
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('r', (select to_jsonb(r)
                                  from auth.update_outbound_api_key('oak_test', pg_temp.ctx_bigint('oak_admin'), 'oak-corr-upd1', pg_temp.ctx_int('key1')
                                      , 'Updated Outbound Key 1', 'Updated description', 'https://api.alpha-v2.example.com'
                                      , '{"header": "Authorization"}'::jsonb, null, 'updated@test.com', pg_temp.ctx_int('a')) r));
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('id', (r ->> '__api_key_id')::int, 'title', r ->> '__title', 'desc', r ->> '__description'
                             , 'url', r ->> '__service_url', 'header', r -> '__extra_data' ->> 'header'
                             , 'email', r ->> '__notification_email')
     from pg_temp.ctx_jsonb('r') r)
    , jsonb_build_object('id', pg_temp.ctx_int('key1'), 'title', 'Updated Outbound Key 1', 'desc', 'Updated description'
                       , 'url', 'https://api.alpha-v2.example.com', 'header', 'Authorization', 'email', 'updated@test.com')
    , 'outbound key updated');

select pg_temp.expect_eq(
    (select jsonb_build_object('api_key', (j.keys ->> 'api_key')::int, 'key_type', j.data_payload ->> 'key_type'
                             , 'title', j.data_payload ->> 'api_key_title')
     from public.journal j
     where j.event_id = 14002
       and j.created_by = 'oak_test'
       and j.correlation_id = 'oak-corr-upd1'
     order by j.created_at desc
     limit 1)
    , jsonb_build_object('api_key', pg_temp.ctx_int('key1'), 'key_type', 'outbound', 'title', 'Updated Outbound Key 1')
    , 'update journal entry correct');

-- ============================================================================
-- update_outbound_api_key_secret rotates encrypted secret
-- ============================================================================
select pg_temp.expect_raises('select auth.update_outbound_api_key_secret(''oak_test'', {oak_reader}, ''oak-corr-rot-deny'', {key1}
        , ''\xAAAA''::bytea, {a})'
    , '32001', 'caller without api_keys.update_api_secret cannot rotate a secret');

-- backlog B-06 (to check): a key in another tenant raises SQLSTATE 02000 (no_data), not a project code;
-- no project code is specified yet, so this pins the current behaviour
select pg_temp.expect_raises('select auth.update_outbound_api_key_secret(''oak_test'', {admin_b}, ''oak-corr-rot-b'', {key1}
        , ''\xAAAA''::bytea, {b})'
    , '02000', 'tenant-b admin cannot rotate tenant a''s secret');

select pg_temp.expect_true(
    (select ak.encrypted_secret = '\xDEADBEEF'::bytea from auth.api_key ak where ak.api_key_id = pg_temp.ctx_int('key1'))
    , 'secret unchanged by the denied rotations');

do $$
begin
    perform pg_temp.ctx_set('r', (select to_jsonb(r)
                                  from auth.update_outbound_api_key_secret('oak_test', pg_temp.ctx_bigint('oak_admin'), 'oak-corr-rot1'
                                      , pg_temp.ctx_int('key1'), '\xCAFEBABE'::bytea, pg_temp.ctx_int('a')) r));
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('id', (pg_temp.ctx_jsonb('r') ->> '__api_key_id')::int
                     , 'service', pg_temp.ctx_jsonb('r') ->> '__service_code'
                     , 'secret_ok', (select ak.encrypted_secret = '\xCAFEBABE'::bytea
                                     from auth.api_key ak
                                     where ak.api_key_id = pg_temp.ctx_int('key1')))
    , jsonb_build_object('id', pg_temp.ctx_int('key1'), 'service', 'oaksvc_alpha', 'secret_ok', true)
    , 'secret rotated');

select pg_temp.expect_raises('select auth.update_outbound_api_key_secret(''oak_test'', {oak_admin}, ''oak-corr-rot-err'', {key1}, null, {a})'
    , '22023', 'correctly rejected null secret');

select pg_temp.expect_eq(
    (select jsonb_build_object('api_key', (j.keys ->> 'api_key')::int, 'action', j.data_payload ->> 'action'
                             , 'key_type', j.data_payload ->> 'key_type', 'service_code', j.data_payload ->> 'service_code')
     from public.journal j
     where j.event_id = 14002
       and j.created_by = 'oak_test'
       and j.correlation_id = 'oak-corr-rot1'
     order by j.created_at desc
     limit 1)
    , jsonb_build_object('api_key', pg_temp.ctx_int('key1'), 'action', 'secret_rotated', 'key_type', 'outbound'
                       , 'service_code', 'oaksvc_alpha')
    , 'rotation journal correct');

-- ============================================================================
-- delete_outbound_api_key removes the key (second key)
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('key2', (select r.__api_key_id
                                     from auth.create_outbound_api_key('oak_test', pg_temp.ctx_bigint('oak_admin'), 'oak-corr-2'
                                         , 'Test Outbound Key 2', 'Second key for delete', 'oaksvc_beta', '\xBEEFCAFE'::bytea
                                         , _tenant_id := pg_temp.ctx_int('a')) r));
end $$;

select pg_temp.expect_raises('select auth.delete_outbound_api_key(''oak_test'', {oak_reader}, ''oak-corr-del-deny'', {key2}, {a})'
    , '32001', 'caller without api_keys.delete_api_key cannot delete an outbound key');

-- backlog B-06 (to check): a key in another tenant raises SQLSTATE 02000 (no_data), not a project code;
-- no project code is specified yet, so this pins the current behaviour
select pg_temp.expect_raises('select auth.delete_outbound_api_key(''oak_test'', {admin_b}, ''oak-corr-del-b'', {key2}, {b})'
    , '02000', 'tenant-b admin cannot delete tenant a''s key');

select pg_temp.expect_true(exists(select from auth.api_key ak where ak.api_key_id = pg_temp.ctx_int('key2'))
    , 'key still exists after the denied deletes');

do $$
begin
    perform pg_temp.ctx_set('r', (select to_jsonb(r)
                                  from auth.delete_outbound_api_key('oak_test', pg_temp.ctx_bigint('oak_admin'), 'oak-corr-del1'
                                      , pg_temp.ctx_int('key2'), pg_temp.ctx_int('a')) r));
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('id', (pg_temp.ctx_jsonb('r') ->> '__api_key_id')::int
                     , 'service', pg_temp.ctx_jsonb('r') ->> '__service_code'
                     , 'rows_left', (select count(*) from auth.api_key where api_key_id = pg_temp.ctx_int('key2')))
    , jsonb_build_object('id', pg_temp.ctx_int('key2'), 'service', 'oaksvc_beta', 'rows_left', 0)
    , 'key deleted');

select pg_temp.expect_eq(
    (select jsonb_build_object('api_key', (j.keys ->> 'api_key')::int, 'key_type', j.data_payload ->> 'key_type'
                             , 'service_code', j.data_payload ->> 'service_code')
     from public.journal j
     where j.event_id = 14003
       and j.created_by = 'oak_test'
       and j.correlation_id = 'oak-corr-del1'
     order by j.created_at desc
     limit 1)
    , jsonb_build_object('api_key', pg_temp.ctx_int('key2'), 'key_type', 'outbound', 'service_code', 'oaksvc_beta')
    , 'delete journal correct');

-- ============================================================================
-- delete / update secret raise for a non-existent key
-- ============================================================================
-- backlog B-06 (to check): SQLSTATE 02000 (no_data) rather than a project code; none specified yet,
-- so these pin the current behaviour
select pg_temp.expect_raises('select auth.delete_outbound_api_key(''oak_test'', {oak_admin}, ''oak-corr-del-err'', -1, {a})'
    , '02000', 'delete correctly raised not found');

select pg_temp.expect_raises('select auth.update_outbound_api_key_secret(''oak_test'', {oak_admin}, ''oak-corr-rot-err2'', -1, ''\xAAAA''::bytea, {a})'
    , '02000', 'update secret correctly raised not found');
