-- ============================================================================
-- an external group for the mappings
-- ============================================================================
do $$
begin
    perform auth.ensure_user_groups('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"title": "Test Mapped Group", "is_external": true}]'::jsonb);
    perform pg_temp.ctx_set('mapped_group', (select ug.user_group_id from auth.user_group ug
                                             where ug.code = 'test_mapped_group' and ug.tenant_id = 1));
end $$;

-- ============================================================================
-- permissions: groups.create_mapping in _tenant_id, the group must be in that tenant
-- ============================================================================
select pg_temp.expect_raises('select * from auth.ensure_user_group_mappings(''test_ef'', {nobody}, ''test_ensure_functions''
        , ''[{"user_group_id": {mapped_group}, "provider_code": "fx_prov", "mapped_object_id": "denied-guid"}]''::jsonb)'
    , '32001', 'a user without permission cannot ensure mappings');

select pg_temp.expect_raises('select * from auth.ensure_user_group_mappings(''test_ef'', {admin_b}, ''test_ensure_functions''
        , ''[{"user_group_id": {mapped_group}, "provider_code": "fx_prov", "mapped_object_id": "denied-guid"}]''::jsonb)'
    , '32001', 'tenant-B admin cannot ensure mappings in tenant 1');

select pg_temp.expect_raises('select * from auth.ensure_user_group_mappings(''test_ef'', {admin_b}, ''test_ensure_functions''
        , ''[{"user_group_id": {mapped_group}, "provider_code": "fx_prov", "mapped_object_id": "denied-guid"}]''::jsonb, {b})'
    , '33011', 'tenant-B admin cannot map a tenant-1 group from tenant B (group not found)');

select pg_temp.expect_count('select from auth.user_group_mapping where mapped_object_id = ''denied-guid'''
    , 0, 'no mapping created by the refused calls');

-- ============================================================================
-- Create mappings using user_group_id
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('by_id', (select jsonb_agg(jsonb_build_object('group', r.__user_group_id, 'provider', r.__provider_code
                                                                        , 'object', r.__mapped_object_id, 'name', r.__mapped_object_name))
        from auth.ensure_user_group_mappings('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
            ('[{"user_group_id": ' || pg_temp.ctx_int('mapped_group') || ', "provider_code": "fx_prov", "mapped_object_id": "test-guid-001", "mapped_object_name": "AAD Test Group 1"}]')::jsonb) r));
end $$;

select pg_temp.expect_eq(pg_temp.ctx_jsonb('by_id')
    , jsonb_build_array(jsonb_build_object('group', pg_temp.ctx_int('mapped_group'), 'provider', 'fx_prov'
                                         , 'object', 'test-guid-001', 'name', 'AAD Test Group 1'))
    , 'created mapping by user_group_id');

-- ============================================================================
-- Create mappings using user_group_title (convenience)
-- ============================================================================
do $$
declare
    __returned int;
begin
    select count(*) into __returned
    from auth.ensure_user_group_mappings('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"user_group_title": "Test Mapped Group", "provider_code": "fx_prov", "mapped_role": "test_admin_role"}]'::jsonb);

    perform pg_temp.expect_eq(
        jsonb_build_object('returned', __returned
            , 'exists', exists(select 1
                               from auth.user_group_mapping ugm
                                        inner join auth.user_group ug on ugm.user_group_id = ug.user_group_id
                               where ug.code = 'test_mapped_group'
                                 and ugm.provider_code = 'fx_prov'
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
    from auth.ensure_user_group_mappings('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
        ('[
            {"user_group_id": ' || __group_id || ', "provider_code": "fx_prov", "mapped_object_id": "test-guid-001", "mapped_object_name": "AAD Test Group 1"},
            {"user_group_title": "Test Mapped Group", "provider_code": "fx_prov", "mapped_role": "test_admin_role"}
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
    from auth.ensure_user_group_mappings('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
        ('[
            {"user_group_id": ' || __group_id || ', "provider_code": "fx_prov", "mapped_object_id": "test-guid-001"},
            {"user_group_title": "Test Mapped Group", "provider_code": "fx_prov", "mapped_role": "test_admin_role"},
            {"user_group_id": ' || __group_id || ', "provider_code": "fx_prov", "mapped_object_id": "test-guid-002", "mapped_object_name": "AAD Test Group 2"}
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
-- B-02: the input is right (a title no group has); the function resolves the title to a code, finds no
-- group in _tenant_id and calls error.raise_52171(0) -> 33011 "User group (group id: 0) does not exist".
-- The code is the right one (group not found); the message carries id 0 instead of the title.
select pg_temp.expect_raises('select * from auth.ensure_user_group_mappings(''test_ef'', {ensurer}, ''test_ensure_functions''
        , ''[{"user_group_title": "Nonexistent Group ZZZZZ", "provider_code": "fx_prov", "mapped_role": "some_role"}]''::jsonb)'
    , '33011', 'Correctly raised error for invalid group title');

-- backlog B-02: the 33011 message says "group id: 0" instead of naming the missing title
select pg_temp.known_issue('B-02', $q$
do $d$
declare
    __msg text;
begin
    begin
        perform * from auth.ensure_user_group_mappings('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
            , '[{"user_group_title": "Nonexistent Group ZZZZZ", "provider_code": "fx_prov", "mapped_role": "some_role"}]'::jsonb);
    exception when sqlstate '33011' then
        get stacked diagnostics __msg = message_text;
    end;
    perform pg_temp.expect_true(__msg like '%Nonexistent Group ZZZZZ%', 'the 33011 message names the missing group title');
end $d$
$q$, 'invalid group title named in the error');

-- ============================================================================
-- Mappings returned in order by user_group_mapping_id
-- ============================================================================
-- input order is guid-002 first; the result follows the mapping id
select pg_temp.expect_eq(
    (select array_agg(r.__mapped_object_id)
     from auth.ensure_user_group_mappings('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
        ('[
            {"user_group_id": ' || pg_temp.ctx_int('mapped_group') || ', "provider_code": "fx_prov", "mapped_object_id": "test-guid-002"},
            {"user_group_id": ' || pg_temp.ctx_int('mapped_group') || ', "provider_code": "fx_prov", "mapped_object_id": "test-guid-001"}
        ]')::jsonb) r)
    , array['test-guid-001', 'test-guid-002'], 'results ordered by mapping id, not by input');
