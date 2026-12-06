-- ============================================================================
-- auth.set_user_group_as_external: permission and tenant checks
-- ============================================================================
select pg_temp.expect_raises('select auth.set_user_group_as_external(''gt_test'', {reader}, ''gt-ext-d'', {group1}, {a})'
    , '32001', 'set_user_group_as_external without groups.update_group');

select pg_temp.expect_raises('select auth.set_user_group_as_external(''gt_test'', {admin_b}, ''gt-ext-e'', {group1}, {b})'
    , '33011', 'set_user_group_as_external on A''s group by the admin of B');

-- ============================================================================
-- set_user_group_as_external sets is_external=true
-- ============================================================================
select pg_temp.ctx_set('before', (select is_external from auth.user_group where user_group_id = pg_temp.ctx_int('group1')));

select auth.set_user_group_as_external('gt_test', pg_temp.ctx_bigint('admin'), 'gt-ext1', pg_temp.ctx_int('group1'), pg_temp.ctx_int('a'));

select pg_temp.expect_eq(
    format('%s -> %s', pg_temp.ctx_bool('before'), (select is_external from auth.user_group where user_group_id = pg_temp.ctx_int('group1')))
    , 'f -> t', 'group1 switched from internal to external (denied calls changed nothing)');

-- ============================================================================
-- set_user_group_as_external journals action=set_external
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('action', j.data_payload ->> 'action', 'user_id', j.user_id, 'tenant_id', j.tenant_id))
     from public.journal j
     where j.event_id = 13002 and j.correlation_id = 'gt-ext1' and j.keys ->> 'group' = pg_temp.ctx_get('group1'))
    , jsonb_build_array(jsonb_build_object('action', 'set_external', 'user_id', pg_temp.ctx_bigint('admin'), 'tenant_id', pg_temp.ctx_int('a')))
    , 'journal correct (set_external)');

-- ============================================================================
-- set_user_group_as_external removes manual members
-- ============================================================================
select auth.create_user_group_member('gt_test', pg_temp.ctx_bigint('admin'), 'gt-ext-mem', pg_temp.ctx_int('ext_mem'), pg_temp.ctx_bigint('member'), pg_temp.ctx_int('a'));

select pg_temp.ctx_set('before', (select count(*) from auth.user_group_member
                                  where user_group_id = pg_temp.ctx_int('ext_mem') and member_type_code = 'manual'));

select auth.set_user_group_as_external('gt_test', pg_temp.ctx_bigint('admin'), 'gt-ext-mem', pg_temp.ctx_int('ext_mem'), pg_temp.ctx_int('a'));

select pg_temp.expect_eq(
    format('%s -> %s', pg_temp.ctx_get('before')
        , (select count(*) from auth.user_group_member where user_group_id = pg_temp.ctx_int('ext_mem')))
    , '1 -> 0', 'manual members removed after set_external');

-- ============================================================================
-- set_user_group_as_hybrid sets is_external=false and keeps mappings
-- ============================================================================
-- group1 is external now; give it a mapping that must survive
select auth.create_user_group_mapping('gt_test', pg_temp.ctx_bigint('admin'), 'gt-hyb-map', pg_temp.ctx_int('group1')
    , pg_temp.ctx_get('prov'), 'hyb-obj', 'Hybrid Object', _tenant_id := pg_temp.ctx_int('a'));

select pg_temp.expect_raises('select auth.set_user_group_as_hybrid(''gt_test'', {reader}, ''gt-hyb-d'', {group1}, {a})'
    , '32001', 'set_user_group_as_hybrid without groups.update_group');

select pg_temp.expect_raises('select auth.set_user_group_as_hybrid(''gt_test'', {admin_b}, ''gt-hyb-e'', {group1}, {b})'
    , '33011', 'set_user_group_as_hybrid on A''s group by the admin of B');

select pg_temp.expect_eq((select is_external from auth.user_group where user_group_id = pg_temp.ctx_int('group1'))
    , true, 'denied set_hybrid calls left group1 external');

select auth.set_user_group_as_hybrid('gt_test', pg_temp.ctx_bigint('admin'), 'gt-hyb1', pg_temp.ctx_int('group1'), pg_temp.ctx_int('a'));

select pg_temp.expect_eq(
    (select jsonb_build_object('is_external', ug.is_external
                             , 'mappings', (select jsonb_agg(m.mapped_object_id) from auth.user_group_mapping m where m.user_group_id = ug.user_group_id))
     from auth.user_group ug
     where ug.user_group_id = pg_temp.ctx_int('group1'))
    , jsonb_build_object('is_external', false, 'mappings', jsonb_build_array('hyb-obj'))
    , 'group set to hybrid, mapping kept');

-- ============================================================================
-- set_user_group_as_hybrid journals action=set_hybrid
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('action', j.data_payload ->> 'action', 'user_id', j.user_id, 'tenant_id', j.tenant_id))
     from public.journal j
     where j.event_id = 13002 and j.correlation_id = 'gt-hyb1' and j.keys ->> 'group' = pg_temp.ctx_get('group1'))
    , jsonb_build_array(jsonb_build_object('action', 'set_hybrid', 'user_id', pg_temp.ctx_bigint('admin'), 'tenant_id', pg_temp.ctx_int('a')))
    , 'journal correct (set_hybrid)');

-- ============================================================================
-- set_user_group_as_internal removes non-manual members and mappings, keeps manual members
-- ============================================================================
-- int_group: a manual member, a mapping and an external member through that mapping (hybrid)
select pg_temp.add_member(pg_temp.ctx_int('int_group'), pg_temp.ctx_bigint('member'), pg_temp.ctx_int('a'));

select pg_temp.ctx_set('int_mapping', (select m.__user_group_mapping_id
    from auth.create_user_group_mapping('gt_test', pg_temp.ctx_bigint('admin'), 'gt-int-map', pg_temp.ctx_int('int_group')
             , pg_temp.ctx_get('prov'), 'ext-obj-1', 'External Object 1', _tenant_id := pg_temp.ctx_int('a')) m));

insert into auth.user_group_member (created_by, user_group_id, user_id, mapping_id, member_type_code)
values ('gt_test', pg_temp.ctx_int('int_group'), pg_temp.ctx_bigint('member'), pg_temp.ctx_int('int_mapping'), 'external');

select pg_temp.expect_raises('select auth.set_user_group_as_internal(''gt_test'', {reader}, ''gt-int-d'', {int_group}, {a})'
    , '32001', 'set_user_group_as_internal without groups.update_group');

select pg_temp.expect_raises('select auth.set_user_group_as_internal(''gt_test'', {admin_b}, ''gt-int-e'', {int_group}, {b})'
    , '33011', 'set_user_group_as_internal on A''s group by the admin of B');

select pg_temp.expect_eq(
    (select jsonb_build_object('members', (select count(*) from auth.user_group_member where user_group_id = pg_temp.ctx_int('int_group'))
                             , 'mappings', (select count(*) from auth.user_group_mapping where user_group_id = pg_temp.ctx_int('int_group'))))
    , jsonb_build_object('members', 2, 'mappings', 1), 'denied set_internal calls left members and mapping in place');

select auth.set_user_group_as_internal('gt_test', pg_temp.ctx_bigint('admin'), 'gt-int1', pg_temp.ctx_int('int_group'), pg_temp.ctx_int('a'));

select pg_temp.expect_eq(
    (select jsonb_build_object('is_external', ug.is_external, 'is_synced', ug.is_synced
                             , 'members', (select jsonb_agg(jsonb_build_object('user_id', m.user_id, 'type', m.member_type_code))
                                           from auth.user_group_member m where m.user_group_id = ug.user_group_id)
                             , 'mappings', (select count(*) from auth.user_group_mapping m where m.user_group_id = ug.user_group_id))
     from auth.user_group ug
     where ug.user_group_id = pg_temp.ctx_int('int_group'))
    , jsonb_build_object('is_external', false, 'is_synced', false
        , 'members', jsonb_build_array(jsonb_build_object('user_id', pg_temp.ctx_bigint('member'), 'type', 'manual'))
        , 'mappings', 0)
    , 'group set to internal: external member and mapping gone, manual member kept');

-- ============================================================================
-- set_user_group_as_internal journals action=set_internal
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('action', j.data_payload ->> 'action', 'user_id', j.user_id, 'tenant_id', j.tenant_id))
     from public.journal j
     where j.event_id = 13002 and j.correlation_id = 'gt-int1' and j.keys ->> 'group' = pg_temp.ctx_get('int_group'))
    , jsonb_build_array(jsonb_build_object('action', 'set_internal', 'user_id', pg_temp.ctx_bigint('admin'), 'tenant_id', pg_temp.ctx_int('a')))
    , 'journal correct (set_internal)');

-- ============================================================================
-- create_external_user_group creates group with mapping in one call
-- ============================================================================
select pg_temp.expect_raises('select auth.create_external_user_group(''gt_test'', {reader}, ''gt-cext-d'', ''GT Denied'', ''{prov}'', true, true, ''denied-obj'', _tenant_id := {a})'
    , '32001', 'create_external_user_group without groups.create_group');

select pg_temp.expect_raises('select auth.create_external_user_group(''gt_test'', {admin_b}, ''gt-cext-e'', ''GT Denied B'', ''{prov}'', true, true, ''denied-obj'', _tenant_id := {a})'
    , '32001', 'create_external_user_group in A by the admin of B');

select pg_temp.ctx_set('ext_group', (select g.__user_group_id
    from auth.create_external_user_group('gt_test', pg_temp.ctx_bigint('admin'), 'gt-cext1', 'GT Test Created External', pg_temp.ctx_get('prov')
             , true, true, 'Ext-Obj-Auto', 'Auto External Object', _tenant_id := pg_temp.ctx_int('a')) g));

select pg_temp.expect_eq(
    (select jsonb_build_object('tenant_id', ug.tenant_id, 'title', ug.title, 'is_external', ug.is_external
                             , 'mappings', (select jsonb_agg(jsonb_build_object('provider', m.provider_code, 'object_id', m.mapped_object_id
                                                                               , 'object_name', m.mapped_object_name, 'role', m.mapped_role))
                                            from auth.user_group_mapping m where m.user_group_id = ug.user_group_id))
     from auth.user_group ug
     where ug.user_group_id = pg_temp.ctx_int('ext_group'))
    , jsonb_build_object('tenant_id', pg_temp.ctx_int('a'), 'title', 'GT Test Created External', 'is_external', true
        , 'mappings', jsonb_build_array(jsonb_build_object('provider', pg_temp.ctx_get('prov'), 'object_id', 'ext-obj-auto'
                                                         , 'object_name', 'Auto External Object', 'role', null)))
    , 'external group with mapping created in A');

-- ============================================================================
-- create_external_user_group with mapped_role instead of mapped_object_id
-- ============================================================================
select pg_temp.ctx_set('role_group', (select g.__user_group_id
    from auth.create_external_user_group('gt_test', pg_temp.ctx_bigint('admin'), 'gt-cext2', 'GT Test External With Role', pg_temp.ctx_get('prov')
             , true, true, null, null, 'admin_role', pg_temp.ctx_int('a')) g));

select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('object_id', mapped_object_id, 'role', mapped_role))
     from auth.user_group_mapping where user_group_id = pg_temp.ctx_int('role_group'))
    , jsonb_build_array(jsonb_build_object('object_id', null, 'role', 'admin_role'))
    , 'external group with mapped_role');

-- ============================================================================
-- round-trip on group1 (hybrid now): external -> hybrid -> internal
-- ============================================================================
select auth.set_user_group_as_external('gt_test', pg_temp.ctx_bigint('admin'), 'gt-rt1', pg_temp.ctx_int('group1'), pg_temp.ctx_int('a'));

select pg_temp.expect_eq((select is_external from auth.user_group where user_group_id = pg_temp.ctx_int('group1'))
    , true, 'round trip: external');

select auth.set_user_group_as_hybrid('gt_test', pg_temp.ctx_bigint('admin'), 'gt-rt2', pg_temp.ctx_int('group1'), pg_temp.ctx_int('a'));

select pg_temp.expect_eq((select is_external from auth.user_group where user_group_id = pg_temp.ctx_int('group1'))
    , false, 'round trip: hybrid');

select auth.set_user_group_as_internal('gt_test', pg_temp.ctx_bigint('admin'), 'gt-rt3', pg_temp.ctx_int('group1'), pg_temp.ctx_int('a'));

select pg_temp.expect_eq(
    (select jsonb_build_object('is_external', ug.is_external
                             , 'mappings', (select count(*) from auth.user_group_mapping m where m.user_group_id = ug.user_group_id))
     from auth.user_group ug
     where ug.user_group_id = pg_temp.ctx_int('group1'))
    , jsonb_build_object('is_external', false, 'mappings', 0), 'round trip: internal, mapping removed');
