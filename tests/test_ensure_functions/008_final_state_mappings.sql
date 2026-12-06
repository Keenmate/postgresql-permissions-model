-- mappings of a group as text, ordered by mapping id: object ids, or 'role:<role>'
create or replace function pg_temp.ef_mappings(_user_group_id int) returns text
    language sql
as
$$
    select string_agg(coalesce(m.mapped_object_id, 'role:' || m.mapped_role), ',' order by m.user_group_mapping_id)
    from auth.user_group_mapping m
    where m.user_group_id = _user_group_id
      and m.provider_code = 'fx_prov'
$$;

-- ============================================================================
-- _is_final_state=false (default) does NOT remove mappings
-- ============================================================================
-- an external group for the mapping tests
select auth.ensure_user_groups('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
    , '[{"title": "FS Mapping Group", "is_external": true}]'::jsonb, 1, 'fs_map_test');

select pg_temp.ctx_set('fs_map_group'
    , (select ug.user_group_id from auth.user_group ug where ug.code = 'fs_mapping_group' and ug.tenant_id = 1));

select auth.ensure_user_group_mappings('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
    ('[
        {"user_group_id": ' || pg_temp.ctx_int('fs_map_group') || ', "provider_code": "fx_prov", "mapped_object_id": "map-guid-001", "mapped_object_name": "AAD Group 1"},
        {"user_group_id": ' || pg_temp.ctx_int('fs_map_group') || ', "provider_code": "fx_prov", "mapped_object_id": "map-guid-002", "mapped_object_name": "AAD Group 2"}
    ]')::jsonb);

select pg_temp.expect_eq(pg_temp.ef_mappings(pg_temp.ctx_int('fs_map_group'))
    , 'map-guid-001,map-guid-002', '2 mappings created');

-- only 1 mapping, _is_final_state defaults to false
select auth.ensure_user_group_mappings('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
    ('[{"user_group_id": ' || pg_temp.ctx_int('fs_map_group') || ', "provider_code": "fx_prov", "mapped_object_id": "map-guid-001"}]')::jsonb);

select pg_temp.expect_eq(pg_temp.ef_mappings(pg_temp.ctx_int('fs_map_group'))
    , 'map-guid-001,map-guid-002', 'Default mode did not remove mappings');

-- ============================================================================
-- _is_final_state=true removes unlisted mappings for same (group, provider)
-- ============================================================================
-- only guid-001, final_state=true => guid-002 is removed
select auth.ensure_user_group_mappings('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
    ('[{"user_group_id": ' || pg_temp.ctx_int('fs_map_group') || ', "provider_code": "fx_prov", "mapped_object_id": "map-guid-001"}]')::jsonb
    , 1, true);

select pg_temp.expect_eq(pg_temp.ef_mappings(pg_temp.ctx_int('fs_map_group'))
    , 'map-guid-001', 'Final state removed guid-002');

-- ============================================================================
-- _is_final_state=true scoped by (group, provider) - other combos untouched
-- ============================================================================
-- another external group with its own mappings
select auth.ensure_user_groups('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
    , '[{"title": "FS Other Map Group", "is_external": true}]'::jsonb, 1, 'fs_map_test');

select pg_temp.ctx_set('other_map_group'
    , (select ug.user_group_id from auth.user_group ug where ug.code = 'fs_other_map_group' and ug.tenant_id = 1));

select auth.ensure_user_group_mappings('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
    ('[
        {"user_group_id": ' || pg_temp.ctx_int('other_map_group') || ', "provider_code": "fx_prov", "mapped_object_id": "other-guid-001"},
        {"user_group_id": ' || pg_temp.ctx_int('other_map_group') || ', "provider_code": "fx_prov", "mapped_object_id": "other-guid-002"}
    ]')::jsonb);

-- final state for fs_mapping_group only
select auth.ensure_user_group_mappings('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
    ('[{"user_group_id": ' || pg_temp.ctx_int('fs_map_group') || ', "provider_code": "fx_prov", "mapped_object_id": "map-guid-001"}]')::jsonb
    , 1, true);

select pg_temp.expect_eq(pg_temp.ef_mappings(pg_temp.ctx_int('other_map_group'))
    , 'other-guid-001,other-guid-002', 'Other group mappings untouched');

-- ============================================================================
-- _is_final_state=true with role-based mappings
-- ============================================================================
select auth.ensure_user_group_mappings('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
    ('[
        {"user_group_id": ' || pg_temp.ctx_int('fs_map_group') || ', "provider_code": "fx_prov", "mapped_role": "role_a"},
        {"user_group_id": ' || pg_temp.ctx_int('fs_map_group') || ', "provider_code": "fx_prov", "mapped_role": "role_b"}
    ]')::jsonb);

select pg_temp.expect_eq(pg_temp.ef_mappings(pg_temp.ctx_int('fs_map_group'))
    , 'map-guid-001,role:role_a,role:role_b', 'role mappings added next to guid-001');

-- final state: keep only role_a and the existing guid-001, remove role_b
select auth.ensure_user_group_mappings('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
    ('[
        {"user_group_id": ' || pg_temp.ctx_int('fs_map_group') || ', "provider_code": "fx_prov", "mapped_object_id": "map-guid-001"},
        {"user_group_id": ' || pg_temp.ctx_int('fs_map_group') || ', "provider_code": "fx_prov", "mapped_role": "role_a"}
    ]')::jsonb, 1, true);

select pg_temp.expect_eq(pg_temp.ef_mappings(pg_temp.ctx_int('fs_map_group'))
    , 'map-guid-001,role:role_a', 'Role mappings synced');
