-- ============================================================================
-- Cache populated on first access
-- ============================================================================
do $$
declare
    __group_ids integer[];
begin
    perform unsecure.clear_user_group_id_cache(pg_temp.ctx_bigint('user_2'), null);

    perform pg_temp.assert_eq(
        (select count(*) from auth.user_group_id_cache where user_id = pg_temp.ctx_bigint('user_2') and tenant_id = 1)
        , 0::bigint, 'Cache should be empty before first access');

    __group_ids := unsecure.get_cached_group_ids(pg_temp.ctx_bigint('user_2'), 1);

    perform pg_temp.expect_eq(
        jsonb_build_object(
            'cache_rows', (select count(*) from auth.user_group_id_cache where user_id = pg_temp.ctx_bigint('user_2') and tenant_id = 1),
            'has_groups', array_length(__group_ids, 1) > 0)
        , '{"cache_rows": 1, "has_groups": true}'::jsonb, 'Cache populated with group IDs');
end $$;

-- ============================================================================
-- Cache hit on second access (expiration unchanged)
-- ============================================================================
do $$
declare
    __exp_before timestamptz;
begin
    select expiration_date from auth.user_group_id_cache
    where user_id = pg_temp.ctx_bigint('user_2') and tenant_id = 1
    into __exp_before;
    perform pg_temp.assert_true(__exp_before is not null, 'Cache row missing before second access');

    perform unsecure.get_cached_group_ids(pg_temp.ctx_bigint('user_2'), 1);

    perform pg_temp.expect_eq(
        (select expiration_date from auth.user_group_id_cache where user_id = pg_temp.ctx_bigint('user_2') and tenant_id = 1)
        , __exp_before, 'Cache hit - expiration unchanged (same data returned)');
end $$;

-- ============================================================================
-- Soft invalidation on group member change (user_2 joins viewers; trigger invalidates)
-- ============================================================================
insert into auth.user_group_member (created_by, user_group_id, user_id, member_type_code)
values ('test', pg_temp.ctx_int('group_2'), pg_temp.ctx_bigint('user_2'), 'manual');

select pg_temp.expect_true(
    (select expiration_date from auth.user_group_id_cache where user_id = pg_temp.ctx_bigint('user_2') and tenant_id = 1) <= now()
    , 'Cache invalidated after group member add');

select pg_temp.expect_true(array_length(unsecure.get_cached_group_ids(pg_temp.ctx_bigint('user_2'), 1), 1) >= 2
    , 'Cache rebuilt with >= 2 group IDs (includes new group)');

delete from auth.user_group_member
where user_group_id = pg_temp.ctx_int('group_2') and user_id = pg_temp.ctx_bigint('user_2') and created_by = 'test';

-- ============================================================================
-- Hard invalidation on user disable
-- ============================================================================
do $$
begin
    perform unsecure.get_cached_group_ids(pg_temp.ctx_bigint('user_2'), 1);

    perform pg_temp.assert_true(exists(select from auth.user_group_id_cache where user_id = pg_temp.ctx_bigint('user_2'))
        , 'Cache should be populated before disable test');

    -- disable triggers the hard-clear of the group ID cache
    update auth.user_info set is_active = false, updated_by = 'test' where user_id = pg_temp.ctx_bigint('user_2');
end $$;

select pg_temp.expect_eq(
    (select count(*) from auth.user_group_id_cache where user_id = pg_temp.ctx_bigint('user_2'))
    , 0, 'Cache hard-cleared on user disable');

update auth.user_info set is_active = true, updated_by = 'test' where user_id = pg_temp.ctx_bigint('user_2');
