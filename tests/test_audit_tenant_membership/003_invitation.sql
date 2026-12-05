-- ============================================================================
-- Invitation action add_tenant_user adds the user to T's Tenant Members group;
-- condition user_not_in_tenant uses the computed membership.
-- ============================================================================
do $$
declare
    __actions jsonb := '[{"action_type_code": "add_tenant_user", "phase_code": "on_accept", "sequence": 0, "condition_code": "user_not_in_tenant"}]';
    __uuid    uuid;
begin
    perform pg_temp.ctx_set('members', (select user_group_id from auth.user_group
                                        where tenant_id = pg_temp.ctx_int('t') and code = 'tenant_members'));

    select i.__uuid from auth.create_invitation('d03', pg_temp.ctx_bigint('admin'), 'd03', pg_temp.ctx_int('t'), 'd03_invitee@test.com', __actions) i
    into __uuid;
    perform auth.accept_invitation('d03', pg_temp.ctx_bigint('admin'), 'd03', __uuid, pg_temp.ctx_bigint('invitee'), _tenant_id := pg_temp.ctx_int('t'));

    -- already a member (direct grant): the condition skips the action
    select i.__uuid from auth.create_invitation('d03', pg_temp.ctx_bigint('admin'), 'd03', pg_temp.ctx_int('t'), 'd03_direct@test.com', __actions) i
    into __uuid;
    perform auth.accept_invitation('d03', pg_temp.ctx_bigint('admin'), 'd03', __uuid, pg_temp.ctx_bigint('direct'), _tenant_id := pg_temp.ctx_int('t'));
    perform pg_temp.ctx_set('direct_invitation', __uuid);
end $$;

select pg_temp.expect_true(
    exists(select from auth.user_group_member
           where user_group_id = pg_temp.ctx_int('members') and user_id = pg_temp.ctx_bigint('invitee'))
    , 'add_tenant_user put the invitee into Tenant Members of T');

select pg_temp.expect_true(
    exists(select from auth.search_users(pg_temp.ctx_bigint('admin'), 'd03', null, 1, 1000, pg_temp.ctx_int('t')) s
           where s.__user_id = pg_temp.ctx_bigint('invitee'))
    , 'the invitee is listed as a member of T');

select pg_temp.expect_eq(
    jsonb_build_object(
        'status', (select ia.status_code
                   from auth.invitation_action ia
                            inner join auth.invitation i on i.invitation_id = ia.invitation_id
                   where i.uuid = pg_temp.ctx_get('direct_invitation')::uuid),
        'in_group', exists(select from auth.user_group_member
                           where user_group_id = pg_temp.ctx_int('members') and user_id = pg_temp.ctx_bigint('direct')))
    , '{"status": "skipped", "in_group": false}'::jsonb, 'user_not_in_tenant skips a member who only has a direct grant');
