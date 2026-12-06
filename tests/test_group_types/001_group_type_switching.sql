-- ============================================================================
-- newly created group is internal (is_external=false)
-- ============================================================================
select pg_temp.expect_eq((select is_external from auth.user_group where user_group_id = pg_temp.ctx_int('group1'))
    , false, 'group is internal');

-- ============================================================================
-- set_user_group_as_external sets is_external=true
-- ============================================================================
select auth.set_user_group_as_external('gt_test', 1, 'gt-ext1', pg_temp.ctx_int('group1'));

select pg_temp.expect_eq((select is_external from auth.user_group where user_group_id = pg_temp.ctx_int('group1'))
    , true, 'group set to external');

-- ============================================================================
-- set_user_group_as_external removes manual members
-- ============================================================================
do $$
declare
    __group_id int;
begin
    select g.__user_group_id from auth.create_user_group('gt_test', 1, 'gt-ext-mem', 'GT Test External Members') g
    into __group_id;

    -- system user (id=1) as manual member
    perform auth.create_user_group_member('gt_test', 1, 'gt-ext-mem', __group_id, 1);
    perform pg_temp.assert_true(exists(select from auth.user_group_member
                                       where user_group_id = __group_id and member_type_code = 'manual')
        , 'manual member not created');

    perform auth.set_user_group_as_external('gt_test', 1, 'gt-ext-mem', __group_id);

    perform pg_temp.expect_eq((select count(*) from auth.user_group_member
                               where user_group_id = __group_id and member_type_code = 'manual')
        , 0::bigint, 'manual members removed after set_external');
end $$;

-- ============================================================================
-- set_user_group_as_external journals action=set_external
-- ============================================================================
select pg_temp.expect_eq(
    (select j.data_payload ->> 'action' from public.journal j
     where j.event_id = 13002 and j.created_by = 'gt_test' and j.correlation_id = 'gt-ext1'
     order by j.created_at desc limit 1)
    , 'set_external', 'journal correct (set_external)');

-- ============================================================================
-- set_user_group_as_hybrid sets is_external=false (keeps mappings)
-- ============================================================================
-- group1 is currently external
select auth.set_user_group_as_hybrid('gt_test', 1, 'gt-hyb1', pg_temp.ctx_int('group1'));

select pg_temp.expect_eq((select is_external from auth.user_group where user_group_id = pg_temp.ctx_int('group1'))
    , false, 'group set to hybrid');

-- ============================================================================
-- set_user_group_as_hybrid journals action=set_hybrid
-- ============================================================================
select pg_temp.expect_eq(
    (select j.data_payload ->> 'action' from public.journal j
     where j.event_id = 13002 and j.created_by = 'gt_test' and j.correlation_id = 'gt-hyb1'
     order by j.created_at desc limit 1)
    , 'set_hybrid', 'journal correct (set_hybrid)');

-- ============================================================================
-- set_user_group_as_internal removes non-manual members and mappings
-- ============================================================================
do $$
declare
    __group_id int;
begin
    select g.__user_group_id from auth.create_user_group('gt_test', 1, 'gt-int1', 'GT Test Internal Switch') g
    into __group_id;

    perform auth.set_user_group_as_external('gt_test', 1, 'gt-int1', __group_id);
    perform auth.create_user_group_mapping('gt_test', 1, 'gt-int1', __group_id
        , 'gt_test_prov', 'ext-obj-1', 'External Object 1');
    perform pg_temp.assert_true(exists(select from auth.user_group_mapping where user_group_id = __group_id)
        , 'mapping not created');

    perform auth.set_user_group_as_internal('gt_test', 1, 'gt-int1', __group_id);
    perform pg_temp.ctx_set('int_group', __group_id);
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('is_external', ug.is_external, 'is_synced', ug.is_synced
                             , 'mappings', (select count(*) from auth.user_group_mapping m where m.user_group_id = ug.user_group_id))
     from auth.user_group ug
     where ug.user_group_id = pg_temp.ctx_int('int_group'))
    , jsonb_build_object('is_external', false, 'is_synced', false, 'mappings', 0), 'group set to internal');

-- ============================================================================
-- set_user_group_as_internal journals action=set_internal
-- ============================================================================
select pg_temp.expect_eq(
    (select j.data_payload ->> 'action' from public.journal j
     where j.event_id = 13002 and j.created_by = 'gt_test' and j.correlation_id = 'gt-int1'
       and j.data_payload ->> 'action' = 'set_internal'
     order by j.created_at desc limit 1)
    , 'set_internal', 'journal correct (set_internal)');

-- ============================================================================
-- create_external_user_group creates group with mapping in one call
-- ============================================================================
select pg_temp.ctx_set('ext_group', (select g.__user_group_id
    from auth.create_external_user_group('gt_test', 1, 'gt-cext1', 'GT Test Created External', 'gt_test_prov'
             , true, true, 'ext-obj-auto', 'Auto External Object') g));

select pg_temp.expect_eq(
    (select jsonb_build_object('is_external', ug.is_external
                             , 'mappings', (select count(*) from auth.user_group_mapping m where m.user_group_id = ug.user_group_id)
                             , 'provider', (select min(m.provider_code) from auth.user_group_mapping m where m.user_group_id = ug.user_group_id))
     from auth.user_group ug
     where ug.user_group_id = pg_temp.ctx_int('ext_group'))
    , jsonb_build_object('is_external', true, 'mappings', 1, 'provider', 'gt_test_prov')
    , 'external group with mapping created');

-- ============================================================================
-- create_external_user_group with mapped_role instead of mapped_object_id
-- ============================================================================
select pg_temp.ctx_set('role_group', (select g.__user_group_id
    from auth.create_external_user_group('gt_test', 1, 'gt-cext2', 'GT Test External With Role', 'gt_test_prov'
             , true, true, null, null, 'admin_role') g));

select pg_temp.expect_eq(
    (select mapped_role from auth.user_group_mapping where user_group_id = pg_temp.ctx_int('role_group'))
    , 'admin_role', 'external group with mapped_role');

-- ============================================================================
-- round-trip: internal -> external -> hybrid -> internal
-- ============================================================================
do $$
declare
    __group_id int := pg_temp.ctx_int('group1');
begin
    -- currently hybrid
    perform auth.set_user_group_as_external('gt_test', 1, 'gt-rt1', __group_id);
    perform pg_temp.assert_eq((select is_external from auth.user_group where user_group_id = __group_id), true, 'step external');

    perform auth.set_user_group_as_hybrid('gt_test', 1, 'gt-rt2', __group_id);
    perform pg_temp.assert_eq((select is_external from auth.user_group where user_group_id = __group_id), false, 'step hybrid');

    perform auth.set_user_group_as_internal('gt_test', 1, 'gt-rt3', __group_id);
    perform pg_temp.expect_eq((select is_external from auth.user_group where user_group_id = __group_id)
        , false, 'round-trip type switching completed');
end $$;
