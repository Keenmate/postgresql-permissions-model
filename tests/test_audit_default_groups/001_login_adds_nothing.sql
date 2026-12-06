-- ============================================================================
-- A user who signs in through any provider, or whose permissions are rebuilt,
-- is not pulled into tenant B's group.
-- ============================================================================

-- login adds no one to a group of another tenant
do $$
declare
    __victim bigint;
begin
    select u.__user_id from auth.ensure_user_from_provider('dg', 3, 'dg', 'dg_aad', 'uid-victim', 'oid-victim'
        , 'dg_victim@abc.com', 'DG victim', 'dg_victim@abc.com') u into __victim;
    perform auth.ensure_groups_and_permissions('dg', 3, 'dg', __victim, 'dg_aad', array['abc'], null);
    perform pg_temp.ctx_set('victim', __victim);
end $$;

select pg_temp.expect_eq(
    jsonb_build_object(
        'in_b_everyone', exists(select from auth.user_group_member
                                where user_group_id = pg_temp.ctx_int('g') and user_id = pg_temp.ctx_bigint('victim')),
        'member_of_b', exists(select from auth.tenant_memberships
                              where tenant_id = pg_temp.ctx_int('b') and user_id = pg_temp.ctx_bigint('victim')),
        'groups', (select count(*) from auth.user_group_member where user_id = pg_temp.ctx_bigint('victim')))
    , jsonb_build_object('in_b_everyone', false, 'member_of_b', false, 'groups', 0)
    , 'login added the user to no group');

-- the permission rebuild adds no one either
do $$
declare
    __other bigint;
begin
    insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, email, can_login)
    values ('dg', 'dg', 'normal', 'dg_other', 'dg_other', 'DG other', 'dg_other@test.com', true)
    returning user_id into __other;

    perform unsecure.recalculate_user_groups('dg', __other, null);
    perform pg_temp.ctx_set('other', __other);
end $$;

select pg_temp.expect_eq(
    jsonb_build_object(
        'groups', (select string_agg(ug.code, ', ') from auth.user_group_member m
                   inner join auth.user_group ug on ug.user_group_id = m.user_group_id
                   where m.user_id = pg_temp.ctx_bigint('other')),
        'member_of_b', exists(select from auth.tenant_memberships
                              where tenant_id = pg_temp.ctx_int('b') and user_id = pg_temp.ctx_bigint('other')))
    , jsonb_build_object('groups', null, 'member_of_b', false)
    , 'recalculate_user_groups added the user to no group');
