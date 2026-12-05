-- ============================================================================
-- create_user_group_mapping — foreign tenant (33011), inactive (33012),
-- duplicate (33023)
-- ============================================================================
do $$
declare
    __mapping_id int;
begin
    select m.__user_group_mapping_id
    from auth.create_user_group_mapping('tss_test', pg_temp.ctx_bigint('admin'), 'tss-7', pg_temp.ctx_int('group_a'), 'tss_prov', 'TSS-A-Object') m
    into __mapping_id;
    perform pg_temp.ctx_set('mapping_a', __mapping_id);
end $$;

do $$
begin
    perform pg_temp.assert_raises(pg_temp.fill('select * from auth.create_user_group_mapping(''tss_test'', {admin}, ''tss-7'', {group_b}, ''tss_prov'', ''tss-x'')')
        , '33011', 'foreign-tenant group');
    perform pg_temp.assert_raises(pg_temp.fill('select * from auth.create_user_group_mapping(''tss_test'', {admin}, ''tss-7'', {group_inactive}, ''tss_prov'', ''tss-x'')')
        , '33012', 'inactive group');
    -- different case, same normalized key
    perform pg_temp.assert_raises(pg_temp.fill('select * from auth.create_user_group_mapping(''tss_test'', {admin}, ''tss-7'', {group_a}, ''tss_prov'', ''tss-a-object'')')
        , '33023', 'duplicate mapping');
    perform pg_temp.expect_true(exists(select from auth.user_group_mapping where user_group_mapping_id = pg_temp.ctx_int('mapping_a'))
        , 'foreign 33011, inactive 33012, duplicate 33023, valid mapping created');
end $$;

-- ============================================================================
-- delete_user_group_mapping — foreign tenant / unknown id (33022), own works
-- ============================================================================
do $$
begin
    perform pg_temp.assert_raises(pg_temp.fill('select * from auth.delete_user_group_mapping(''tss_test'', {admin}, ''tss-8'', {mapping_b}, 1)')
        , '33022', 'foreign-tenant mapping');
    perform pg_temp.assert_true(exists(select from auth.user_group_mapping where user_group_mapping_id = pg_temp.ctx_int('mapping_b'))
        , 'foreign-tenant mapping kept');
    perform pg_temp.assert_raises(pg_temp.fill('select * from auth.delete_user_group_mapping(''tss_test'', {admin}, ''tss-8'', -1, 1)')
        , '33022', 'unknown mapping');

    perform auth.delete_user_group_mapping('tss_test', pg_temp.ctx_bigint('admin'), 'tss-8', pg_temp.ctx_int('mapping_a'), 1);
    perform pg_temp.expect_false(exists(select from auth.user_group_mapping where user_group_mapping_id = pg_temp.ctx_int('mapping_a'))
        , 'foreign/unknown 33022, own mapping deleted');
end $$;
