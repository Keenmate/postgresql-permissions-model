-- ============================================================================
-- Condition evaluation — user_not_in_tenant skips when already member
-- ============================================================================
do $$
declare
    __inv_id bigint;
begin
    -- target already in tenant 1 (membership is computed: a group of tenant 1)
    insert into auth.user_group_member (created_by, user_group_id, user_id, member_type_code)
    select 'test_inv', ug.user_group_id, pg_temp.ctx_bigint('target'), 'manual'
    from auth.user_group ug
    where ug.tenant_id = 1 and ug.code = 'tenant_members'
    on conflict do nothing;

    select ci.__invitation_id
    from auth.create_invitation('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-cond-1', 1, 'inv_target@test.com'
        , _actions := format('[
            {"action_type_code": "add_tenant_user",  "phase_code": "on_accept", "sequence": 0,
             "condition_code": "user_not_in_tenant"},
            {"action_type_code": "add_group_member", "phase_code": "on_accept", "sequence": 1,
             "condition_code": "user_not_in_group", "payload": {"user_group_id": %s}}
        ]', pg_temp.ctx_int('group'))::jsonb) ci
    into __inv_id;

    perform pg_temp.ctx_set('cond_inv', __inv_id);

    perform auth.accept_invitation('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-cond-2'
        , (select uuid from auth.invitation where invitation_id = __inv_id), pg_temp.ctx_bigint('target'));
end $$;

select pg_temp.expect_eq((select status_code from auth.invitation_action
                          where invitation_id = pg_temp.ctx_bigint('cond_inv') and action_type_code = 'add_tenant_user')
    , 'skipped', 'add_tenant_user skipped (user already in tenant)');

-- completed or skipped depending on earlier files (001/003 already put target into the group)
select pg_temp.expect_true((select status_code from auth.invitation_action
                            where invitation_id = pg_temp.ctx_bigint('cond_inv') and action_type_code = 'add_group_member')
                               in ('completed', 'skipped')
    , 'add_group_member status completed or skipped (condition evaluated)');

select pg_temp.expect_eq((select status_code from auth.invitation where invitation_id = pg_temp.ctx_bigint('cond_inv'))
    , 'completed', 'Invitation completed');
