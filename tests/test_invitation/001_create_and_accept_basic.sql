-- ============================================================================
-- Create invitation with inline actions and accept — database actions execute
-- ============================================================================
do $$
declare
    __r record;
begin
    select ci.__invitation_id, ci.__uuid, ci.__on_create_actions
    from auth.create_invitation('test_inv', pg_temp.ctx_bigint('inviter'), 'inv-corr-1', 1, 'inv_target@test.com'
        , _actions := format('[
            {"action_type_code": "add_tenant_user",  "phase_code": "on_accept", "sequence": 0, "condition_code": "user_not_in_tenant"},
            {"action_type_code": "add_group_member", "phase_code": "on_accept", "sequence": 1, "payload": {"user_group_id": %s}}
        ]', pg_temp.ctx_int('group'))::jsonb
        , _message := 'Welcome aboard!') ci
    into __r;

    perform pg_temp.ctx_set('inv_1', __r.__invitation_id);
    perform pg_temp.ctx_set('inv_1_uuid', __r.__uuid);
    perform pg_temp.ctx_set('inv_1_on_create', __r.__on_create_actions);
end $$;

select pg_temp.expect_true(pg_temp.ctx_get('inv_1') <> '' and pg_temp.ctx_get('inv_1_uuid') <> '', 'Invitation created');

select pg_temp.expect_eq(pg_temp.ctx_jsonb('inv_1_on_create'), '[]'::jsonb, 'No on_create actions returned (as expected)');

select pg_temp.expect_eq((select status_code from auth.invitation where invitation_id = pg_temp.ctx_bigint('inv_1'))
    , 'pending', 'Invitation status is pending');

select pg_temp.expect_count('select 1 from auth.invitation_action where invitation_id = {inv_1} and status_code = ''pending'''
    , 2, '2 pending actions created');

-- accept
do $$
begin
    perform auth.accept_invitation('test_inv', pg_temp.ctx_bigint('inviter'), 'inv-corr-2'
        , (select uuid from auth.invitation where invitation_id = pg_temp.ctx_bigint('inv_1')), pg_temp.ctx_bigint('target'));
end $$;

select pg_temp.expect_count('select 1 from auth.user_group_member ugm
        inner join auth.user_group ug on ug.user_group_id = ugm.user_group_id
    where ug.tenant_id = 1 and ug.code = ''tenant_members'' and ugm.user_id = {target}'
    , 1, 'Target user added to tenant');

select pg_temp.expect_count('select 1 from auth.user_group_member where user_group_id = {group} and user_id = {target}'
    , 1, 'Target user added to group');

select pg_temp.expect_count('select 1 from auth.invitation_action where invitation_id = {inv_1} and status_code = ''completed'''
    , 2, 'All 2 actions completed');

select pg_temp.expect_eq((select status_code from auth.invitation where invitation_id = pg_temp.ctx_bigint('inv_1'))
    , 'completed', 'Invitation status is completed');
