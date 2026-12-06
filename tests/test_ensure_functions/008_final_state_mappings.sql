-- ============================================================================
-- _is_final_state=false (default) does NOT remove mappings
-- ============================================================================
do $$
declare
    __group_id int;
    __before   int;
begin
    -- an external group for the mapping tests
    perform auth.ensure_user_groups('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"title": "FS Mapping Group", "is_external": true}]'::jsonb, 1, 'fs_map_test');

    select user_group_id into __group_id
    from auth.user_group where code = 'fs_mapping_group' and tenant_id = 1;
    perform pg_temp.ctx_set('fs_map_group', __group_id);

    perform auth.ensure_user_group_mappings('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
        ('[
            {"user_group_id": ' || __group_id || ', "provider_code": "fx_prov", "mapped_object_id": "map-guid-001", "mapped_object_name": "AAD Group 1"},
            {"user_group_id": ' || __group_id || ', "provider_code": "fx_prov", "mapped_object_id": "map-guid-002", "mapped_object_name": "AAD Group 2"}
        ]')::jsonb);

    select count(*) into __before
    from auth.user_group_mapping where user_group_id = __group_id and provider_code = 'fx_prov';

    -- only 1 mapping, _is_final_state defaults to false
    perform auth.ensure_user_group_mappings('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
        ('[{"user_group_id": ' || __group_id || ', "provider_code": "fx_prov", "mapped_object_id": "map-guid-001"}]')::jsonb);

    perform pg_temp.expect_eq(
        jsonb_build_object('before', __before
            , 'after', (select count(*) from auth.user_group_mapping where user_group_id = __group_id and provider_code = 'fx_prov'))
        , '{"before": 2, "after": 2}'::jsonb
        , 'Default mode did not remove mappings');
end $$;

-- ============================================================================
-- _is_final_state=true removes unlisted mappings for same (group, provider)
-- ============================================================================
-- only guid-001, final_state=true => guid-002 is removed
do $$
begin
    perform auth.ensure_user_group_mappings('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
        ('[{"user_group_id": ' || pg_temp.ctx_int('fs_map_group') || ', "provider_code": "fx_prov", "mapped_object_id": "map-guid-001"}]')::jsonb
        , 1, true);
end $$;

select pg_temp.expect_eq(
    jsonb_build_object(
        'count', (select count(*) from auth.user_group_mapping where user_group_id = pg_temp.ctx_int('fs_map_group') and provider_code = 'fx_prov'),
        'has_001', exists(select 1 from auth.user_group_mapping where user_group_id = pg_temp.ctx_int('fs_map_group') and mapped_object_id = 'map-guid-001'),
        'has_002', exists(select 1 from auth.user_group_mapping where user_group_id = pg_temp.ctx_int('fs_map_group') and mapped_object_id = 'map-guid-002'))
    , '{"count": 1, "has_001": true, "has_002": false}'::jsonb
    , 'Final state removed guid-002');

-- ============================================================================
-- _is_final_state=true scoped by (group, provider) - other combos untouched
-- ============================================================================
do $$
declare
    __other_group_id int;
begin
    -- another external group with its own mappings
    perform auth.ensure_user_groups('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"title": "FS Other Map Group", "is_external": true}]'::jsonb, 1, 'fs_map_test');

    select user_group_id into __other_group_id
    from auth.user_group where code = 'fs_other_map_group' and tenant_id = 1;

    perform auth.ensure_user_group_mappings('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
        ('[
            {"user_group_id": ' || __other_group_id || ', "provider_code": "fx_prov", "mapped_object_id": "other-guid-001"},
            {"user_group_id": ' || __other_group_id || ', "provider_code": "fx_prov", "mapped_object_id": "other-guid-002"}
        ]')::jsonb);

    -- final state for fs_mapping_group only
    perform auth.ensure_user_group_mappings('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
        ('[{"user_group_id": ' || pg_temp.ctx_int('fs_map_group') || ', "provider_code": "fx_prov", "mapped_object_id": "map-guid-001"}]')::jsonb
        , 1, true);

    perform pg_temp.expect_eq(
        (select count(*) from auth.user_group_mapping where user_group_id = __other_group_id and provider_code = 'fx_prov')
        , 2::bigint, 'Other group mappings untouched');
end $$;

-- ============================================================================
-- _is_final_state=true with role-based mappings
-- ============================================================================
do $$
declare
    __group_id int := pg_temp.ctx_int('fs_map_group');
begin
    perform auth.ensure_user_group_mappings('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
        ('[
            {"user_group_id": ' || __group_id || ', "provider_code": "fx_prov", "mapped_role": "role_a"},
            {"user_group_id": ' || __group_id || ', "provider_code": "fx_prov", "mapped_role": "role_b"}
        ]')::jsonb);

    -- final state: keep only role_a and the existing guid-001, remove role_b
    perform auth.ensure_user_group_mappings('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
        ('[
            {"user_group_id": ' || __group_id || ', "provider_code": "fx_prov", "mapped_object_id": "map-guid-001"},
            {"user_group_id": ' || __group_id || ', "provider_code": "fx_prov", "mapped_role": "role_a"}
        ]')::jsonb, 1, true);

    perform pg_temp.expect_eq(
        jsonb_build_object(
            'count', (select count(*) from auth.user_group_mapping where user_group_id = __group_id and provider_code = 'fx_prov'),
            'role_a', exists(select 1 from auth.user_group_mapping where user_group_id = __group_id and mapped_role = 'role_a'),
            'role_b', exists(select 1 from auth.user_group_mapping where user_group_id = __group_id and mapped_role = 'role_b'))
        , '{"count": 2, "role_a": true, "role_b": false}'::jsonb
        , 'Role mappings synced');
end $$;
