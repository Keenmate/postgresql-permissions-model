-- ============================================================================
-- permissions: groups.create_group in _tenant_id
-- ============================================================================
select pg_temp.expect_raises('select * from auth.ensure_user_groups(''test_ef'', {nobody}, ''test_ensure_functions''
        , ''[{"title": "Denied Group"}]''::jsonb)'
    , '32001', 'a user without permission cannot ensure groups');

select pg_temp.expect_raises('select * from auth.ensure_user_groups(''test_ef'', {admin_b}, ''test_ensure_functions''
        , ''[{"title": "Denied Group"}]''::jsonb)'
    , '32001', 'tenant-B admin cannot ensure groups in tenant 1');

select pg_temp.expect_count('select from auth.user_group where code = ''denied_group'''
    , 0, 'no group created by the denied calls');

-- ============================================================================
-- Create new user groups
-- ============================================================================
do $$
declare
    __returned int;
begin
    select count(*) into __returned
    from auth.ensure_user_groups('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"title": "Test Editors"}, {"title": "Test Viewers"}]'::jsonb);

    perform pg_temp.expect_eq(
        jsonb_build_object('returned', __returned
            , 'editors', exists(select 1 from auth.user_group where code = 'test_editors' and tenant_id = 1)
            , 'viewers', exists(select 1 from auth.user_group where code = 'test_viewers' and tenant_id = 1))
        , '{"returned": 2, "editors": true, "viewers": true}'::jsonb
        , 'Created 2 groups');
end $$;

-- ============================================================================
-- ensure_user_groups is idempotent
-- ============================================================================
do $$
declare
    __before   int := (select count(*) from auth.user_group where code in ('test_editors', 'test_viewers') and tenant_id = 1);
    __returned int;
begin
    select count(*) into __returned
    from auth.ensure_user_groups('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"title": "Test Editors"}, {"title": "Test Viewers"}]'::jsonb);

    perform pg_temp.expect_eq(
        jsonb_build_object('count', (select count(*) from auth.user_group where code in ('test_editors', 'test_viewers') and tenant_id = 1)
            , 'returned', __returned)
        , jsonb_build_object('count', __before, 'returned', 2)
        , 'Idempotent');
end $$;

-- ============================================================================
-- idempotent re-call keeps the existing rows (ids and flags)
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('group_ids', (select string_agg(user_group_id::text, ',' order by code)
                                          from auth.user_group where code in ('test_editors', 'test_viewers') and tenant_id = 1));
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('ids', string_agg(r.__user_group_id::text, ',' order by r.__code)
                             , 'external', bool_or(r.__is_external))
     from auth.ensure_user_groups('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"title": "Test Editors", "is_external": true}, {"title": "Test Viewers", "is_external": true}]'::jsonb) r)
    , jsonb_build_object('ids', pg_temp.ctx_get('group_ids'), 'external', false)
    , 'idempotent - same ids, existing groups stay internal');

-- ============================================================================
-- Groups with various flags (is_external, is_active, is_assignable)
-- ============================================================================
do $$
begin
    perform auth.ensure_user_groups('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"title": "Test External Group", "is_external": true, "is_assignable": false}]'::jsonb);
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('external', ug.is_external, 'active', ug.is_active, 'assignable', ug.is_assignable, 'system', ug.is_system)
     from auth.user_group ug
     where ug.code = 'test_external_group' and ug.tenant_id = 1)
    , '{"external": true, "active": true, "assignable": false, "system": false}'::jsonb
    , 'Flags correct (external=t, active=t, assignable=f, system=f)');

-- ============================================================================
-- Mix of existing and new groups
-- ============================================================================
do $$
declare
    __returned int;
begin
    select count(*) into __returned
    from auth.ensure_user_groups('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"title": "Test Editors"}, {"title": "Test Managers"}]'::jsonb);

    perform pg_temp.expect_eq(
        jsonb_build_object('returned', __returned
            , 'new_managers', exists(select 1 from auth.user_group where code = 'test_managers' and tenant_id = 1))
        , '{"returned": 2, "new_managers": true}'::jsonb
        , 'Mix of existing+new');
end $$;

-- ============================================================================
-- is_system is always false (cannot create system groups via ensure)
-- ============================================================================
select pg_temp.expect_eq(
    (select ug.is_system from auth.user_group ug where ug.code = 'test_editors' and ug.tenant_id = 1)
    , false, 'is_system=false as expected');

-- ============================================================================
-- Returns all requested groups including pre-existing
-- ============================================================================
-- Editors and Viewers already exist, Analysts is new
select pg_temp.expect_eq(
    (select count(*)
     from auth.ensure_user_groups('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"title": "Test Editors"}, {"title": "Test Viewers"}, {"title": "Test Analysts"}]'::jsonb))
    , 3::bigint, 'Returns all 3 requested groups');
