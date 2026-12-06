-- ============================================================================
-- auth.create_user_group: admin of A creates a group in A
-- ============================================================================
select pg_temp.ctx_set('group_id', (select g.__user_group_id
    from auth.create_user_group('grp_crud_test', pg_temp.ctx_bigint('admin'), 'gc-corr-1', 'GC Test Group'
             , _tenant_id := pg_temp.ctx_int('a')) g));

select pg_temp.expect_eq(
    (select jsonb_build_object('tenant_id', ug.tenant_id, 'title', ug.title, 'is_active', ug.is_active
                             , 'is_assignable', ug.is_assignable, 'is_external', ug.is_external, 'is_system', ug.is_system)
     from auth.user_group ug
     where ug.user_group_id = pg_temp.ctx_int('group_id'))
    , jsonb_build_object('tenant_id', pg_temp.ctx_int('a'), 'title', 'GC Test Group', 'is_active', true
                       , 'is_assignable', true, 'is_external', false, 'is_system', false)
    , 'group created in A with the default flags');

select pg_temp.expect_raises('select auth.create_user_group(''grp_crud_test'', {reader}, ''gc-corr-1d'', ''GC Denied'', _tenant_id := {a})'
    , '32001', 'create_user_group without groups.create_group');

select pg_temp.expect_raises('select auth.create_user_group(''grp_crud_test'', {admin_b}, ''gc-corr-1e'', ''GC Denied B'', _tenant_id := {a})'
    , '32001', 'create_user_group in A by the admin of B');

-- ============================================================================
-- auth.update_user_group updates group fields
-- ============================================================================
select pg_temp.expect_raises('select auth.update_user_group(''grp_crud_test'', {reader}, ''gc-corr-2d'', {group_id}, ''GC Hijacked'', true, true, false, {a})'
    , '32001', 'update_user_group without groups.update_group');

select pg_temp.expect_raises('select auth.update_user_group(''grp_crud_test'', {admin_b}, ''gc-corr-2e'', {group_id}, ''GC Hijacked'', true, true, false, {b})'
    , '33011', 'update_user_group of A''s group by the admin of B (own tenant id)');

select pg_temp.expect_eq((select title from auth.user_group where user_group_id = pg_temp.ctx_int('group_id'))
    , 'GC Test Group', 'denied updates left the title unchanged');

select pg_temp.ctx_set('r', (select g.__user_group_id
    from auth.update_user_group('grp_crud_test', pg_temp.ctx_bigint('admin'), 'gc-corr-2'
             , pg_temp.ctx_int('group_id'), 'GC Test Group Updated', true, true, false, pg_temp.ctx_int('a')) g));

select pg_temp.expect_eq(
    jsonb_build_object('id', pg_temp.ctx_int('r')
        , 'row', (select jsonb_build_object('title', title, 'is_assignable', is_assignable, 'is_active', is_active, 'is_external', is_external)
                  from auth.user_group where user_group_id = pg_temp.ctx_int('group_id')))
    , jsonb_build_object('id', pg_temp.ctx_int('group_id')
        , 'row', jsonb_build_object('title', 'GC Test Group Updated', 'is_assignable', true, 'is_active', true, 'is_external', false))
    , 'group updated');

-- ============================================================================
-- auth.create_user_group_member adds member to group
-- ============================================================================
select pg_temp.expect_raises('select auth.create_user_group_member(''grp_crud_test'', {reader}, ''gc-corr-3d'', {group_id}, {target}, {a})'
    , '32001', 'create_user_group_member without groups.create_member');

select pg_temp.expect_raises('select auth.create_user_group_member(''grp_crud_test'', {admin_b}, ''gc-corr-3e'', {group_id}, {target}, {b})'
    , '33011', 'create_user_group_member on A''s group by the admin of B');

select pg_temp.expect_count('select from auth.user_group_member where user_group_id = {group_id}'
    , 0, 'denied adds left the group empty');

select pg_temp.ctx_set('r', (select m.__user_group_member_id
    from auth.create_user_group_member('grp_crud_test', pg_temp.ctx_bigint('admin'), 'gc-corr-3'
             , pg_temp.ctx_int('group_id'), pg_temp.ctx_bigint('target'), pg_temp.ctx_int('a')) m));

select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('member_id', ugm.member_id, 'user_id', ugm.user_id, 'type', ugm.member_type_code))
     from auth.user_group_member ugm
     where ugm.user_group_id = pg_temp.ctx_int('group_id'))
    , jsonb_build_array(jsonb_build_object('member_id', pg_temp.ctx_bigint('r')
                                         , 'user_id', pg_temp.ctx_bigint('target'), 'type', 'manual'))
    , 'target added as the only manual member');

-- ============================================================================
-- auth.delete_user_group_member removes member from group
-- ============================================================================
select pg_temp.expect_raises('select auth.delete_user_group_member(''grp_crud_test'', {reader}, ''gc-corr-4d'', {group_id}, {target}, {a})'
    , '32001', 'delete_user_group_member without groups.delete_member');

select pg_temp.expect_raises('select auth.delete_user_group_member(''grp_crud_test'', {admin_b}, ''gc-corr-4e'', {group_id}, {target}, {b})'
    , '33011', 'delete_user_group_member on A''s group by the admin of B');

select pg_temp.expect_count('select from auth.user_group_member where user_group_id = {group_id} and user_id = {target}'
    , 1, 'denied removals left the member in place');

select auth.delete_user_group_member('grp_crud_test', pg_temp.ctx_bigint('admin'), 'gc-corr-4'
    , pg_temp.ctx_int('group_id'), pg_temp.ctx_bigint('target'), pg_temp.ctx_int('a'));

select pg_temp.expect_count('select from auth.user_group_member where user_group_id = {group_id}'
    , 0, 'member removed from group');

-- ============================================================================
-- auth.create_user_group_mapping
-- ============================================================================
select pg_temp.expect_raises('select auth.create_user_group_mapping(''grp_crud_test'', {reader}, ''gc-corr-5d'', {group_id}, ''{prov}'', ''denied-object'', _tenant_id := {a})'
    , '32001', 'create_user_group_mapping without groups.create_mapping');

select pg_temp.expect_raises('select auth.create_user_group_mapping(''grp_crud_test'', {admin_b}, ''gc-corr-5e'', {group_id}, ''{prov}'', ''denied-object'', _tenant_id := {b})'
    , '33011', 'create_user_group_mapping on A''s group by the admin of B');

select pg_temp.ctx_set('mapping_id', (select m.__user_group_mapping_id
    from auth.create_user_group_mapping('grp_crud_test', pg_temp.ctx_bigint('admin'), 'gc-corr-5'
             , pg_temp.ctx_int('group_id'), pg_temp.ctx_get('prov'), 'Test-Object-Id', 'Test Mapping'
             , _tenant_id := pg_temp.ctx_int('a')) m));

select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('id', m.user_group_mapping_id, 'provider', m.provider_code
                                       , 'object_id', m.mapped_object_id, 'object_name', m.mapped_object_name, 'role', m.mapped_role))
     from auth.user_group_mapping m
     where m.user_group_id = pg_temp.ctx_int('group_id'))
    , jsonb_build_array(jsonb_build_object('id', pg_temp.ctx_int('mapping_id'), 'provider', pg_temp.ctx_get('prov')
                                         , 'object_id', 'test-object-id', 'object_name', 'Test Mapping', 'role', null))
    , 'only the admin''s mapping exists, object id lowercased');

-- ============================================================================
-- auth.delete_user_group_mapping
-- ============================================================================
select pg_temp.expect_raises('select auth.delete_user_group_mapping(''grp_crud_test'', {reader}, ''gc-corr-5f'', {mapping_id}, {a})'
    , '32001', 'delete_user_group_mapping without groups.delete_mapping');

select pg_temp.expect_raises('select auth.delete_user_group_mapping(''grp_crud_test'', {admin_b}, ''gc-corr-5g'', {mapping_id}, {b})'
    , '33022', 'delete_user_group_mapping of A''s mapping by the admin of B');

select pg_temp.expect_count('select from auth.user_group_mapping where user_group_mapping_id = {mapping_id}'
    , 1, 'denied deletes left the mapping in place');

select auth.delete_user_group_mapping('grp_crud_test', pg_temp.ctx_bigint('admin'), 'gc-corr-5h'
    , pg_temp.ctx_int('mapping_id'), pg_temp.ctx_int('a'));

select pg_temp.expect_count('select from auth.user_group_mapping where user_group_mapping_id = {mapping_id}'
    , 0, 'mapping deleted');

-- ============================================================================
-- auth.delete_user_group deletes a non-system group
-- ============================================================================
select pg_temp.ctx_set('del_group_id', (select g.__user_group_id
    from auth.create_user_group('grp_crud_test', pg_temp.ctx_bigint('admin'), 'gc-corr-6a', 'GC Delete Me Group'
             , _tenant_id := pg_temp.ctx_int('a')) g));

select pg_temp.expect_raises('select auth.delete_user_group(''grp_crud_test'', {reader}, ''gc-corr-6d'', {del_group_id}, {a})'
    , '32001', 'delete_user_group without groups.delete_group');

select pg_temp.expect_raises('select auth.delete_user_group(''grp_crud_test'', {admin_b}, ''gc-corr-6e'', {del_group_id}, {b})'
    , '33011', 'delete_user_group of A''s group by the admin of B');

select pg_temp.expect_count('select from auth.user_group where user_group_id = {del_group_id}'
    , 1, 'denied deletes left the group in place');

select pg_temp.ctx_set('r', (select g.__user_group_id
    from auth.delete_user_group('grp_crud_test', pg_temp.ctx_bigint('admin'), 'gc-corr-6b'
             , pg_temp.ctx_int('del_group_id'), pg_temp.ctx_int('a')) g));

select pg_temp.expect_eq(
    jsonb_build_object('returned', pg_temp.ctx_int('r')
        , 'exists', exists(select from auth.user_group where user_group_id = pg_temp.ctx_int('del_group_id')))
    , jsonb_build_object('returned', pg_temp.ctx_int('del_group_id'), 'exists', false)
    , 'group deleted');

select pg_temp.expect_raises('select auth.delete_user_group(''grp_crud_test'', {admin}, ''gc-corr-6s'', {sys_group}, {a})'
    , '33014', 'delete_user_group refuses a system group');

select pg_temp.expect_count('select from auth.user_group where user_group_id = {sys_group}'
    , 1, 'system group still exists');
