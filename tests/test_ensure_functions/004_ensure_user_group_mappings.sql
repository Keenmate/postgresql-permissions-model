-- ============================================================================
-- Create mappings using user_group_id
-- ============================================================================
do $$
declare
    __group_id int;
    __returned int;
begin
    -- an external group for the mappings
    perform auth.ensure_user_groups('test_ef', 1, 'test_ensure_functions'
        , '[{"title": "Test Mapped Group", "is_external": true}]'::jsonb);

    select ug.user_group_id into __group_id
    from auth.user_group ug
    where ug.code = 'test_mapped_group' and ug.tenant_id = 1;
    perform pg_temp.ctx_set('mapped_group', __group_id);

    select count(*) into __returned
    from auth.ensure_user_group_mappings('test_ef', 1, 'test_ensure_functions',
        ('[{"user_group_id": ' || __group_id || ', "provider_code": "test_ef_prov", "mapped_object_id": "test-guid-001", "mapped_object_name": "AAD Test Group 1"}]')::jsonb);

    perform pg_temp.expect_eq(__returned, 1, 'Created mapping by user_group_id');
end $$;

-- ============================================================================
-- Create mappings using user_group_title (convenience)
-- ============================================================================
do $$
declare
    __returned int;
begin
    select count(*) into __returned
    from auth.ensure_user_group_mappings('test_ef', 1, 'test_ensure_functions'
        , '[{"user_group_title": "Test Mapped Group", "provider_code": "test_ef_prov", "mapped_role": "test_admin_role"}]'::jsonb);

    perform pg_temp.expect_eq(
        jsonb_build_object('returned', __returned
            , 'exists', exists(select 1
                               from auth.user_group_mapping ugm
                                        inner join auth.user_group ug on ugm.user_group_id = ug.user_group_id
                               where ug.code = 'test_mapped_group'
                                 and ugm.provider_code = 'test_ef_prov'
                                 and ugm.mapped_role = 'test_admin_role'))
        , '{"returned": 1, "exists": true}'::jsonb
        , 'Created mapping by user_group_title');
end $$;

-- ============================================================================
-- ensure_user_group_mappings is idempotent
-- ============================================================================
do $$
declare
    __group_id int := pg_temp.ctx_int('mapped_group');
    __before   int := (select count(*) from auth.user_group_mapping where user_group_id = pg_temp.ctx_int('mapped_group'));
    __returned int;
begin
    select count(*) into __returned
    from auth.ensure_user_group_mappings('test_ef', 1, 'test_ensure_functions',
        ('[
            {"user_group_id": ' || __group_id || ', "provider_code": "test_ef_prov", "mapped_object_id": "test-guid-001", "mapped_object_name": "AAD Test Group 1"},
            {"user_group_title": "Test Mapped Group", "provider_code": "test_ef_prov", "mapped_role": "test_admin_role"}
        ]')::jsonb);

    perform pg_temp.expect_eq(
        jsonb_build_object('count', (select count(*) from auth.user_group_mapping where user_group_id = __group_id), 'returned', __returned)
        , jsonb_build_object('count', __before, 'returned', 2)
        , 'Idempotent');
end $$;

-- ============================================================================
-- Multiple mappings in one call (mix of id and title)
-- ============================================================================
do $$
declare
    __group_id int := pg_temp.ctx_int('mapped_group');
    __returned int;
begin
    select count(*) into __returned
    from auth.ensure_user_group_mappings('test_ef', 1, 'test_ensure_functions',
        ('[
            {"user_group_id": ' || __group_id || ', "provider_code": "test_ef_prov", "mapped_object_id": "test-guid-001"},
            {"user_group_title": "Test Mapped Group", "provider_code": "test_ef_prov", "mapped_role": "test_admin_role"},
            {"user_group_id": ' || __group_id || ', "provider_code": "test_ef_prov", "mapped_object_id": "test-guid-002", "mapped_object_name": "AAD Test Group 2"}
        ]')::jsonb);

    -- 2 existing (guid-001, admin_role) + 1 new (guid-002)
    perform pg_temp.expect_eq(
        jsonb_build_object('returned', __returned, 'total', (select count(*) from auth.user_group_mapping where user_group_id = __group_id))
        , '{"returned": 3, "total": 3}'::jsonb
        , 'Multiple mappings');
end $$;

-- ============================================================================
-- Invalid user_group_title raises error
-- ============================================================================
select pg_temp.expect_raises('select * from auth.ensure_user_group_mappings(''test_ef'', 1, ''test_ensure_functions''
        , ''[{"user_group_title": "Nonexistent Group ZZZZZ", "provider_code": "test_ef_prov", "mapped_role": "some_role"}]''::jsonb)'
    , '33011', 'Correctly raised error for invalid group title');

-- ============================================================================
-- Mappings returned in order by user_group_mapping_id
-- ============================================================================
do $$
declare
    __group_id int := pg_temp.ctx_int('mapped_group');
    __first_id int;
    __last_id  int;
begin
    select min(__user_group_mapping_id), max(__user_group_mapping_id) into __first_id, __last_id
    from auth.ensure_user_group_mappings('test_ef', 1, 'test_ensure_functions',
        ('[
            {"user_group_id": ' || __group_id || ', "provider_code": "test_ef_prov", "mapped_object_id": "test-guid-001"},
            {"user_group_id": ' || __group_id || ', "provider_code": "test_ef_prov", "mapped_object_id": "test-guid-002"}
        ]')::jsonb);

    perform pg_temp.expect_true(__first_id < __last_id, 'Results ordered by mapping_id');
end $$;
