-- ============================================================================
-- Create invitation in tenant A with inline actions and accept - database actions execute
-- ============================================================================
select pg_temp.expect_false(exists(select 1 from auth.tenant_memberships
                                   where tenant_id = pg_temp.ctx_int('a') and user_id = pg_temp.ctx_bigint('target'))
    , 'precondition: target is not a member of tenant A');

do $$
declare
    __r record;
begin
    select ci.__invitation_id, ci.__uuid, ci.__on_create_actions
    from auth.create_invitation('test_inv', pg_temp.ctx_bigint('inviter'), 'inv-corr-1', pg_temp.ctx_int('a'), 'inv_target@test.com'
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

-- the returned id and uuid point at the stored invitation
select pg_temp.expect_eq(
    (select jsonb_build_object('uuid', i.uuid::text, 'tenant', i.tenant_id, 'inviter', i.inviter_user_id
                             , 'email', i.target_email, 'message', i.message, 'status', i.status_code)
     from auth.invitation i
     where i.invitation_id = pg_temp.ctx_bigint('inv_1'))
    , jsonb_build_object('uuid', pg_temp.ctx_get('inv_1_uuid'), 'tenant', pg_temp.ctx_int('a'), 'inviter', pg_temp.ctx_bigint('inviter')
                       , 'email', 'inv_target@test.com', 'message', 'Welcome aboard!', 'status', 'pending')
    , 'invitation stored in tenant A, pending, with the inviter, email and message');

select pg_temp.expect_eq(pg_temp.ctx_jsonb('inv_1_on_create'), '[]'::jsonb, 'No on_create actions returned (as expected)');

select pg_temp.expect_eq(
    (select string_agg(ia.action_type_code || ':' || ia.condition_code || ':' || ia.status_code, ', ' order by ia.sequence)
     from auth.invitation_action ia
     where ia.invitation_id = pg_temp.ctx_bigint('inv_1'))
    , 'add_tenant_user:user_not_in_tenant:pending, add_group_member:always:pending', '2 pending actions created');

-- accept (the inviter holds invitations.accept_invitation in A)
do $$
begin
    perform auth.accept_invitation('test_inv', pg_temp.ctx_bigint('inviter'), 'inv-corr-2'
        , pg_temp.ctx_get('inv_1_uuid')::uuid, pg_temp.ctx_bigint('target'), _tenant_id := pg_temp.ctx_int('a'));
end $$;

select pg_temp.expect_count('select 1 from auth.user_group_member ugm
        inner join auth.user_group ug on ug.user_group_id = ugm.user_group_id
    where ug.tenant_id = {a} and ug.code = ''tenant_members'' and ugm.user_id = {target} and ugm.member_type_code = ''manual'''
    , 1, 'Target user added to tenant A''s Tenant Members');

select pg_temp.expect_true(exists(select 1 from auth.tenant_memberships
                                  where tenant_id = pg_temp.ctx_int('a') and user_id = pg_temp.ctx_bigint('target'))
    , 'Target is now a member of tenant A');

select pg_temp.expect_count('select 1 from auth.user_group_member where user_group_id = {group} and user_id = {target}'
    , 1, 'Target user added to group');

select pg_temp.expect_eq(
    (select string_agg(ia.action_type_code || ':' || ia.status_code, ', ' order by ia.sequence)
     from auth.invitation_action ia
     where ia.invitation_id = pg_temp.ctx_bigint('inv_1'))
    , 'add_tenant_user:completed, add_group_member:completed', 'Both actions completed');

select pg_temp.expect_eq(
    (select jsonb_build_object('status', status_code, 'target_user', target_user_id, 'accepted', accepted_at is not null)
     from auth.invitation where invitation_id = pg_temp.ctx_bigint('inv_1'))
    , jsonb_build_object('status', 'completed', 'target_user', pg_temp.ctx_bigint('target'), 'accepted', true)
    , 'Invitation completed, target user and accepted_at stored');
