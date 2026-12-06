-- ============================================================================
-- create_tenant: needs tenants.create_tenant in tenant 1
-- ============================================================================
select pg_temp.expect_raises(
    'select auth.create_tenant(''tenant_test'', {plain}, ''tenant-test-deny'', ''Tcrud Denied'', ''tcrud_denied'')'
    , '32001', 'create_tenant without the permission rejected');

select pg_temp.expect_raises(
    'select auth.create_tenant(''tenant_test'', {admin_b}, ''tenant-test-deny-b'', ''Tcrud Denied B'', ''tcrud_denied_b'', _tenant_id := {b})'
    , '32001', 'create_tenant with the permission only in tenant B rejected');

select pg_temp.expect_count('select from auth.tenant where code in (''tcrud_denied'', ''tcrud_denied_b'')', 0
    , 'no tenant created by the rejected calls');

-- ============================================================================
-- create_tenant returns the new tenant
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('created',
        (select to_jsonb(ct)
         from auth.create_tenant('tenant_test', pg_temp.ctx_bigint('sys_admin'), 'tenant-test-1', 'Tcrud Alpha', 'tcrud_alpha') ct));
    perform pg_temp.ctx_set('tenant', pg_temp.ctx_jsonb('created') ->> '__tenant_id');
end $$;

select pg_temp.expect_eq(
    pg_temp.ctx_jsonb('created') - '__tenant_id' - '__uuid'
    , jsonb_build_object('__title', 'Tcrud Alpha', '__code', 'tcrud_alpha', '__is_removable', true, '__is_assignable', true
        , '__access_type_code', (select access_type_code from auth.tenant where tenant_id = pg_temp.ctx_int('tenant'))
        , '__is_default', false)
    , 'create_tenant returned the tenant');

select pg_temp.expect_eq(
    (select jsonb_build_object('uuid', uuid::text, 'title', title, 'code', code, 'is_removable', is_removable
                             , 'is_assignable', is_assignable, 'created_by', created_by)
     from auth.tenant
     where tenant_id = pg_temp.ctx_int('tenant'))
    , jsonb_build_object('uuid', pg_temp.ctx_jsonb('created') ->> '__uuid', 'title', 'Tcrud Alpha', 'code', 'tcrud_alpha'
        , 'is_removable', true, 'is_assignable', true, 'created_by', 'tenant_test')
    , 'tenant row stored');

-- ============================================================================
-- create_tenant creates the default groups (Tenant Admins, Tenant Members)
-- ============================================================================
select pg_temp.expect_eq(
    (select array_agg(title order by title) from auth.user_group where tenant_id = pg_temp.ctx_int('tenant'))
    , array ['Tenant Admins', 'Tenant Members'], 'default groups created');

-- ============================================================================
-- create_tenant journals event 11001
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('count', count(*), 'tenant', max((j.keys ->> 'tenant')::int), 'user_id', max(j.user_id)
                             , 'title', max(j.data_payload ->> 'tenant_title'), 'code', max(j.data_payload ->> 'tenant_code'))
     from public.journal j
     where j.event_id = 11001
       and j.created_by = 'tenant_test'
       and j.correlation_id = 'tenant-test-1')
    , jsonb_build_object('count', 1, 'tenant', pg_temp.ctx_int('tenant'), 'user_id', pg_temp.ctx_bigint('sys_admin')
        , 'title', 'Tcrud Alpha', 'code', 'tcrud_alpha')
    , 'create_tenant journal keys and payload');

-- ============================================================================
-- update_tenant: needs tenants.update_tenant in the tenant
-- ============================================================================
select pg_temp.expect_raises(
    'select auth.update_tenant(''tenant_test'', {plain}, ''tenant-test-upd-deny'', {a}, ''Tcrud Denied'')'
    , '32001', 'update_tenant without the permission rejected');

select pg_temp.expect_raises(
    'select auth.update_tenant(''tenant_test'', {admin_b}, ''tenant-test-upd-deny-b'', {a}, ''Tcrud Denied'')'
    , '32001', 'tenant B admin cannot update tenant A');

-- a code change also needs tenants.update_tenant in tenant 1
select pg_temp.expect_raises(
    'select auth.update_tenant(''tenant_test'', {admin_a}, ''tenant-test-upd-deny-code'', {a}, ''Tcrud Denied'', ''tcrud_denied'')'
    , '32001', 'tenant admin cannot change its tenant''s code');

select pg_temp.expect_eq(
    (select jsonb_build_object('title', title, 'code', code) from auth.tenant where tenant_id = pg_temp.ctx_int('a'))
    , jsonb_build_object('title', 'Fx a', 'code', 'fx_a'), 'tenant A unchanged after the rejected updates');

-- ============================================================================
-- update_tenant: the tenant's admin renames it
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('updated',
        (select jsonb_build_object('tenant_id', ut.__tenant_id, 'title', ut.__title, 'code', ut.__code)
         from auth.update_tenant('tenant_test', pg_temp.ctx_bigint('admin_a'), 'tenant-test-upd', pg_temp.ctx_int('a'), 'Tcrud Beta') ut));
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('returned', pg_temp.ctx_jsonb('updated')
        , 'stored', (select jsonb_build_object('tenant_id', tenant_id, 'title', title, 'code', code)
                     from auth.tenant where tenant_id = pg_temp.ctx_int('a')))
    , jsonb_build_object('returned', jsonb_build_object('tenant_id', pg_temp.ctx_int('a'), 'title', 'Tcrud Beta', 'code', 'fx_a')
        , 'stored', jsonb_build_object('tenant_id', pg_temp.ctx_int('a'), 'title', 'Tcrud Beta', 'code', 'fx_a'))
    , 'tenant renamed by its admin');

-- ============================================================================
-- update_tenant journals event 11002
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('count', count(*), 'tenant', max((j.keys ->> 'tenant')::int), 'user_id', max(j.user_id)
                             , 'payload', jsonb_agg(j.data_payload))
     from public.journal j
     where j.event_id = 11002
       and j.created_by = 'tenant_test'
       and j.correlation_id = 'tenant-test-upd')
    , jsonb_build_object('count', 1, 'tenant', pg_temp.ctx_int('a'), 'user_id', pg_temp.ctx_bigint('admin_a')
        , 'payload', jsonb_build_array(jsonb_build_object('tenant_title', 'Tcrud Beta', 'tenant_code', null
            , 'is_assignable', null, 'is_removable', null)))
    , 'update_tenant journal keys and payload');

-- ============================================================================
-- update_tenant: a caller holding update_tenant in the tenant and in tenant 1 changes the code
-- ============================================================================
select pg_temp.expect_eq(
    (select ut.__code
     from auth.update_tenant('tenant_test', pg_temp.ctx_bigint('code_admin'), 'tenant-test-upd-code', pg_temp.ctx_int('a')
         , 'Tcrud Beta', 'tcrud_beta') ut)
    , 'tcrud_beta', 'code changed with the permission in the tenant and in tenant 1');

-- ============================================================================
-- search_tenants: read_all_tenants in tenant 1 searches every tenant
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('id', st.__tenant_id, 'title', st.__title, 'code', st.__code, 'total', st.__total_items)
                      order by st.__title)
     from auth.search_tenants(pg_temp.ctx_bigint('sys_admin'), 'tenant-test-search', '{"search_text": "Tcrud"}'::jsonb, 1, 30, 1, null) st)
    , jsonb_build_array(
        jsonb_build_object('id', pg_temp.ctx_int('tenant'), 'title', 'Tcrud Alpha', 'code', 'tcrud_alpha', 'total', 2),
        jsonb_build_object('id', pg_temp.ctx_int('a'), 'title', 'Tcrud Beta', 'code', 'tcrud_beta', 'total', 2))
    , 'search found both tenants');

-- ============================================================================
-- search_tenants pagination (page_size = 1): one row per page, total = 2
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('title', st.__title, 'total', st.__total_items))
     from auth.search_tenants(pg_temp.ctx_bigint('sys_admin'), 'tenant-test-page', '{"search_text": "Tcrud"}'::jsonb, 1, 1, 1, null) st)
    , '[{"title": "Tcrud Alpha", "total": 2}]'::jsonb, 'page 1 of size 1');

select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('title', st.__title, 'total', st.__total_items))
     from auth.search_tenants(pg_temp.ctx_bigint('sys_admin'), 'tenant-test-page', '{"search_text": "Tcrud"}'::jsonb, 2, 1, 1, null) st)
    , '[{"title": "Tcrud Beta", "total": 2}]'::jsonb, 'page 2 of size 1');

-- ============================================================================
-- search_tenants: denials
-- ============================================================================
select pg_temp.expect_raises(
    'select auth.search_tenants({plain}, ''tenant-test-search-deny'', null, 1, 30, 1, null)'
    , '32001', 'search_tenants in tenant 1 without read_all_tenants rejected');

select pg_temp.expect_raises(
    'select auth.search_tenants({admin_b}, ''tenant-test-search-deny-b'', null, 1, 30, {b}, {a})'
    , '34002', 'tenant B admin cannot search tenant A');

-- ============================================================================
-- delete_tenant: denials on a fresh tenant
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('del_uuid',
        (select ct.__uuid::text
         from auth.create_tenant('tenant_test', pg_temp.ctx_bigint('sys_admin'), 'tenant-test-del-setup', 'Tcrud Deletable', 'tcrud_del') ct));
end $$;

select pg_temp.expect_raises(
    'select auth.delete_tenant(''tenant_test'', {plain}, ''tenant-test-del-deny'', ''{del_uuid}'', {a})'
    , '32001', 'delete_tenant without the permission rejected');

select pg_temp.expect_raises(
    'select auth.delete_tenant(''tenant_test'', {admin_b}, ''tenant-test-del-deny-b'', ''{del_uuid}'', {b})'
    , '32001', 'tenant B admin cannot delete another tenant');

select pg_temp.expect_eq(
    (select deleted_at from auth.tenant where uuid = pg_temp.ctx_get('del_uuid')::uuid)
    , null::timestamptz, 'tenant live after the rejected deletes');

-- ============================================================================
-- delete_tenant soft-deletes the tenant (row remains, deleted_at set)
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('deleted',
        (select jsonb_build_object('uuid', dt.__uuid::text, 'code', dt.__code, 'tenant_id', dt.__tenant_id)
         from auth.delete_tenant('tenant_test', pg_temp.ctx_bigint('sys_admin'), 'tenant-test-del', pg_temp.ctx_get('del_uuid')::uuid) dt));
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('returned', pg_temp.ctx_jsonb('deleted')
        , 'deleted', (select deleted_at is not null from auth.tenant where uuid = pg_temp.ctx_get('del_uuid')::uuid))
    , jsonb_build_object('returned', jsonb_build_object('uuid', pg_temp.ctx_get('del_uuid'), 'code', 'tcrud_del'
            , 'tenant_id', (select tenant_id from auth.tenant where uuid = pg_temp.ctx_get('del_uuid')::uuid))
        , 'deleted', true)
    , 'tenant soft-deleted, delete_tenant returned it');
