-- ============================================================================
-- auth.create_user_group creates a group
-- ============================================================================
do $$
declare
    __group_id int;
begin
    select g.__user_group_id
    from auth.create_user_group('grp_crud_test', 1, 'gc-corr-1', 'GC Test Group') g
    into __group_id;

    perform pg_temp.assert_not_null(__group_id, 'create_user_group returned an id');
    perform pg_temp.ctx_set('group_id', __group_id);
end $$;

do $$
declare
    __code      text;
    __is_active boolean;
begin
    select code, is_active from auth.user_group where user_group_id = pg_temp.ctx_int('group_id')
    into __code, __is_active;

    perform pg_temp.assert_not_null(__code, 'group code');
    perform pg_temp.expect_eq(__is_active, true, 'group created');
end $$;

-- ============================================================================
-- auth.update_user_group updates group fields
-- ============================================================================
do $$
declare
    __result_id int;
begin
    select g.__user_group_id
    from auth.update_user_group('grp_crud_test', 1, 'gc-corr-2',
        pg_temp.ctx_int('group_id'), 'GC Test Group Updated', true, true, false) g
    into __result_id;

    perform pg_temp.expect_eq(
        jsonb_build_object('id', __result_id, 'title', (select title from auth.user_group where user_group_id = pg_temp.ctx_int('group_id')))
        , jsonb_build_object('id', pg_temp.ctx_int('group_id'), 'title', 'GC Test Group Updated'), 'group updated');
end $$;

-- ============================================================================
-- auth.create_user_group_member adds member to group
-- ============================================================================
select pg_temp.expect_true(
    (select m.__user_group_member_id
     from auth.create_user_group_member('grp_crud_test', 1, 'gc-corr-3', pg_temp.ctx_int('group_id'), pg_temp.ctx_bigint('target_id')) m) is not null
    , 'member added');

-- ============================================================================
-- auth.delete_user_group_member removes member from group
-- ============================================================================
do $$
begin
    perform auth.delete_user_group_member('grp_crud_test', 1, 'gc-corr-4', pg_temp.ctx_int('group_id'), pg_temp.ctx_bigint('target_id'));

    perform pg_temp.expect_false(exists(select from auth.user_group_member
                                        where user_group_id = pg_temp.ctx_int('group_id') and user_id = pg_temp.ctx_bigint('target_id'))
        , 'member removed from group');
end $$;

-- ============================================================================
-- auth.create_user_group_mapping + auth.delete_user_group_mapping
-- ============================================================================
do $$
declare
    __mapping_id int;
begin
    select m.__user_group_mapping_id
    from auth.create_user_group_mapping('grp_crud_test', 1, 'gc-corr-5',
        pg_temp.ctx_int('group_id'), 'grp_crud_prov', 'test-object-id', 'Test Mapping') m
    into __mapping_id;

    perform pg_temp.assert_not_null(__mapping_id, 'create_user_group_mapping returned an id');

    perform auth.delete_user_group_mapping('grp_crud_test', 1, 'gc-corr-5', __mapping_id);

    perform pg_temp.expect_false(exists(select from auth.user_group_mapping where user_group_mapping_id = __mapping_id)
        , 'mapping created and then deleted');
end $$;

-- ============================================================================
-- auth.delete_user_group deletes a non-system group
-- ============================================================================
do $$
declare
    __group_id  int;
    __result_id int;
begin
    select g.__user_group_id
    from auth.create_user_group('grp_crud_test', 1, 'gc-corr-6a', 'GC Delete Me Group') g
    into __group_id;

    select g.__user_group_id
    from auth.delete_user_group('grp_crud_test', 1, 'gc-corr-6b', __group_id) g
    into __result_id;

    perform pg_temp.assert_false(exists(select from auth.user_group where user_group_id = __group_id), 'group row gone');
    perform pg_temp.expect_eq(__result_id, __group_id, 'group deleted');
end $$;
