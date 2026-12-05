-- ============================================================================
-- Create new user groups
-- ============================================================================
do $$
declare
    __returned int;
begin
    select count(*) into __returned
    from auth.ensure_user_groups('test_ef', 1, 'test_ensure_functions'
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
    from auth.ensure_user_groups('test_ef', 1, 'test_ensure_functions'
        , '[{"title": "Test Editors"}, {"title": "Test Viewers"}]'::jsonb);

    perform pg_temp.expect_eq(
        jsonb_build_object('count', (select count(*) from auth.user_group where code in ('test_editors', 'test_viewers') and tenant_id = 1)
            , 'returned', __returned)
        , jsonb_build_object('count', __before, 'returned', 2)
        , 'Idempotent');
end $$;

-- ============================================================================
-- Groups with various flags (is_external, is_active, is_assignable)
-- ============================================================================
do $$
begin
    perform auth.ensure_user_groups('test_ef', 1, 'test_ensure_functions'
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
    from auth.ensure_user_groups('test_ef', 1, 'test_ensure_functions'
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
     from auth.ensure_user_groups('test_ef', 1, 'test_ensure_functions'
        , '[{"title": "Test Editors"}, {"title": "Test Viewers"}, {"title": "Test Analysts"}]'::jsonb))
    , 3::bigint, 'Returns all 3 requested groups');
