-- ============================================================================
-- get_mfa_policies - filter by tenant/group/user, unfiltered
-- ============================================================================
-- re-create one policy per scope (the previous file deleted all)
do $$
begin
    perform pg_temp.ctx_set('global_policy', (select p.__mfa_policy_id
                                              from auth.create_mfa_policy('test', pg_temp.ctx_bigint('pol_admin'), 'test-corr-mfapol-08a') p));
    perform pg_temp.ctx_set('tenant_policy', (select p.__mfa_policy_id
                                              from auth.create_mfa_policy('test', pg_temp.ctx_bigint('pol_admin_a'), 'test-corr-mfapol-08b'
                                                  , _tenant_id := pg_temp.ctx_int('pol_a')) p));
    perform pg_temp.ctx_set('group_policy', (select p.__mfa_policy_id
                                             from auth.create_mfa_policy('test', pg_temp.ctx_bigint('pol_admin_a'), 'test-corr-mfapol-08c'
                                                 , _tenant_id := pg_temp.ctx_int('pol_a'), _user_group_id := pg_temp.ctx_int('pol_grp')) p));
    perform pg_temp.ctx_set('user_policy', (select p.__mfa_policy_id
                                            from auth.create_mfa_policy('test', pg_temp.ctx_bigint('pol_admin_a'), 'test-corr-mfapol-08d'
                                                , _tenant_id := pg_temp.ctx_int('pol_a'), _target_user_id := pg_temp.ctx_bigint('pol_user1')
                                                , _mfa_required := false) p));
end $$;

-- unfiltered lists every tenant's policies: all four of ours are in it
select pg_temp.expect_eq(
    (select array_agg(p.__mfa_policy_id order by p.__mfa_policy_id)
     from auth.get_mfa_policies(pg_temp.ctx_bigint('pol_admin'), 'test-corr-mfapol-08e') p
     where p.__mfa_policy_id in (pg_temp.ctx_bigint('global_policy'), pg_temp.ctx_bigint('tenant_policy')
                               , pg_temp.ctx_bigint('group_policy'), pg_temp.ctx_bigint('user_policy')))
    , array[pg_temp.ctx_bigint('global_policy'), pg_temp.ctx_bigint('tenant_policy'), pg_temp.ctx_bigint('group_policy'), pg_temp.ctx_bigint('user_policy')]
    , 'Unfiltered get_mfa_policies (tenant 1) returns all four policies');

select pg_temp.expect_eq(
    (select array_agg(p.__mfa_policy_id order by p.__mfa_policy_id)
     from auth.get_mfa_policies(pg_temp.ctx_bigint('pol_admin_a'), 'test-corr-mfapol-08f', _tenant_id := pg_temp.ctx_int('pol_a')) p)
    , array[pg_temp.ctx_bigint('tenant_policy'), pg_temp.ctx_bigint('group_policy'), pg_temp.ctx_bigint('user_policy')]
    , 'Filter by tenant A returns exactly its three policies (not the global one)');

select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('id', p.__mfa_policy_id, 'tenant', p.__tenant_id, 'group', p.__user_group_id
                                       , 'user', p.__user_id, 'required', p.__mfa_required, 'created_by', p.__created_by))
     from auth.get_mfa_policies(pg_temp.ctx_bigint('pol_admin_a'), 'test-corr-mfapol-08g'
         , _tenant_id := pg_temp.ctx_int('pol_a'), _user_group_id := pg_temp.ctx_int('pol_grp')) p)
    , jsonb_build_array(jsonb_build_object('id', pg_temp.ctx_bigint('group_policy'), 'tenant', pg_temp.ctx_int('pol_a')
        , 'group', pg_temp.ctx_int('pol_grp'), 'user', null, 'required', true, 'created_by', 'test'))
    , 'Filter by user_group_id returns only the group policy, with its columns');

select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('id', p.__mfa_policy_id, 'tenant', p.__tenant_id, 'group', p.__user_group_id
                                       , 'user', p.__user_id, 'required', p.__mfa_required))
     from auth.get_mfa_policies(pg_temp.ctx_bigint('pol_admin_a'), 'test-corr-mfapol-08h'
         , _tenant_id := pg_temp.ctx_int('pol_a'), _target_user_id := pg_temp.ctx_bigint('pol_user1')) p)
    , jsonb_build_array(jsonb_build_object('id', pg_temp.ctx_bigint('user_policy'), 'tenant', pg_temp.ctx_int('pol_a')
        , 'group', null, 'user', pg_temp.ctx_bigint('pol_user1'), 'required', false))
    , 'Filter by target_user_id returns only the user policy, with its columns');

-- ============================================================================
-- Denials
-- ============================================================================
select pg_temp.expect_raises('select * from auth.get_mfa_policies({pol_nobody}, ''test-corr-mfapol-08x'', {pol_a})'
    , '32001', 'caller without get_mfa_policies cannot list policies');

select pg_temp.expect_raises('select * from auth.get_mfa_policies({pol_admin_a}, ''test-corr-mfapol-08y'')'
    , '32001', 'tenant-A admin cannot list every tenant''s policies (tenant null = tenant 1)');

select pg_temp.expect_raises('select * from auth.get_mfa_policies({pol_admin_b}, ''test-corr-mfapol-08z'', {pol_a})'
    , '32001', 'tenant-B admin cannot list tenant A''s policies');

select pg_temp.expect_count('select from auth.get_mfa_policies({pol_admin_b}, ''test-corr-mfapol-08w'', {pol_b}, {pol_grp})'
    , 0, 'tenant-B admin filtering its own tenant by A''s group sees nothing');
