-- ============================================================================
-- create_tenant returns valid tenant_id and uuid
-- ============================================================================
do $$
declare
    __tenant_id int;
    __uuid      uuid;
    __title     text;
    __code      text;
begin
    select ct.__tenant_id, ct.__uuid, ct.__title, ct.__code
    from auth.create_tenant('tenant_test', pg_temp.ctx_bigint('admin'), 'tenant-test-1', 'Test Tenant Alpha', 'test_tenant_alpha') ct
    into __tenant_id, __uuid, __title, __code;

    perform pg_temp.ctx_set('tenant', __tenant_id);
    perform pg_temp.ctx_set('created', jsonb_build_object('has_id', __tenant_id is not null, 'has_uuid', __uuid is not null
        , 'title', __title, 'code', __code));
end $$;

select pg_temp.expect_eq(pg_temp.ctx_jsonb('created')
    , jsonb_build_object('has_id', true, 'has_uuid', true, 'title', 'Test Tenant Alpha', 'code', 'test_tenant_alpha')
    , 'tenant created');

-- ============================================================================
-- create_tenant creates default groups (Tenant Admins, Tenant Members)
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('admins', count(*) filter (where title = 'Tenant Admins')
                             , 'members', count(*) filter (where title = 'Tenant Members'))
     from auth.user_group
     where tenant_id = pg_temp.ctx_int('tenant'))
    , jsonb_build_object('admins', 1, 'members', 1), 'default groups created');

-- ============================================================================
-- create_tenant journals event 11001
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('tenant', (j.keys ->> 'tenant')::int, 'title', j.data_payload ->> 'tenant_title'
                             , 'code', j.data_payload ->> 'tenant_code')
     from public.journal j
     where j.event_id = 11001
       and j.created_by = 'tenant_test'
       and j.correlation_id = 'tenant-test-1'
     order by j.created_at desc
     limit 1)
    , jsonb_build_object('tenant', pg_temp.ctx_int('tenant'), 'title', 'Test Tenant Alpha', 'code', 'test_tenant_alpha')
    , 'create_tenant journal keys and payload');

-- ============================================================================
-- tenant row exists in auth.tenant with correct data
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('title', title, 'code', code, 'is_removable', is_removable, 'is_assignable', is_assignable)
     from auth.tenant
     where tenant_id = pg_temp.ctx_int('tenant'))
    , jsonb_build_object('title', 'Test Tenant Alpha', 'code', 'test_tenant_alpha', 'is_removable', true, 'is_assignable', true)
    , 'tenant data correct');

-- ============================================================================
-- update_tenant modifies title and code
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('updated',
        (select jsonb_build_object('title', ut.__title, 'code', ut.__code)
         from auth.update_tenant('tenant_test', 1, 'tenant-test-upd', pg_temp.ctx_int('tenant'), 'Test Tenant Beta', 'test_tenant_beta') ut));
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('returned', pg_temp.ctx_jsonb('updated')
        , 'stored', (select jsonb_build_object('title', title, 'code', code) from auth.tenant where tenant_id = pg_temp.ctx_int('tenant')))
    , jsonb_build_object('returned', jsonb_build_object('title', 'Test Tenant Beta', 'code', 'test_tenant_beta')
        , 'stored', jsonb_build_object('title', 'Test Tenant Beta', 'code', 'test_tenant_beta'))
    , 'tenant updated');

-- ============================================================================
-- update_tenant journals event 11002
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('tenant', (j.keys ->> 'tenant')::int, 'title', j.data_payload ->> 'tenant_title')
     from public.journal j
     where j.event_id = 11002
       and j.created_by = 'tenant_test'
       and j.correlation_id = 'tenant-test-upd'
     order by j.created_at desc
     limit 1)
    , jsonb_build_object('tenant', pg_temp.ctx_int('tenant'), 'title', 'Test Tenant Beta')
    , 'update_tenant journal keys and payload');

-- ============================================================================
-- search_tenants finds the created tenant
-- ============================================================================
select pg_temp.expect_eq(
    (select st.__title
     from auth.search_tenants(pg_temp.ctx_bigint('admin'), 'tenant-test-search', '{"search_text": "Beta"}'::jsonb, 1, 30, 1, null) st
     where st.__tenant_id = pg_temp.ctx_int('tenant'))
    , 'Test Tenant Beta', 'search found tenant');

-- ============================================================================
-- search_tenants pagination (page_size=1)
-- ============================================================================
select pg_temp.expect_true(
    (select count(*) from auth.search_tenants(pg_temp.ctx_bigint('admin'), 'tenant-test-page', null, 1, 1, 1, null)) <= 1
    , 'page_size=1 returned at most 1 row');

-- ============================================================================
-- delete_tenant soft-deletes a fresh tenant (row remains, deleted_at set)
-- ============================================================================
do $$
declare
    __uuid       uuid;
    __deleted_id int;
begin
    select ct.__uuid from auth.create_tenant('tenant_test', 1, 'tenant-test-del-setup', 'Deletable Tenant', 'del_tenant') ct
    into __uuid;

    select dt.__tenant_id from auth.delete_tenant('tenant_test', 1, 'tenant-test-del', __uuid) dt
    into __deleted_id;

    perform pg_temp.expect_eq(
        (select count(*) from auth.tenant where tenant_id = __deleted_id and deleted_at is not null)
        , 1::bigint, 'tenant soft-deleted');
end $$;

-- ============================================================================
-- full soft-delete/restore/purge lifecycle lives in test_tenant_soft_delete
-- ============================================================================
select pg_temp.pass('skipped (lifecycle covered by test_tenant_soft_delete suite)');
