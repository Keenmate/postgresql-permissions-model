-- ============================================================================
-- Condition evaluation: the same two conditional actions are skipped for a user
-- who already is a tenant member and in the group (target, from 001) and
-- executed for a user who is neither (cond_new)
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object(
        'in_tenant', exists(select 1 from auth.tenant_memberships tm
                            where tm.tenant_id = pg_temp.ctx_int('a') and tm.user_id = pg_temp.ctx_bigint('target'))
      , 'in_group', exists(select 1 from auth.user_group_member ugm
                           where ugm.user_group_id = pg_temp.ctx_int('group') and ugm.user_id = pg_temp.ctx_bigint('target'))))
    , '{"in_tenant": true, "in_group": true}'::jsonb, 'precondition: target is in tenant A and in the group (001)');

select pg_temp.expect_eq(
    (select jsonb_build_object(
        'in_tenant', exists(select 1 from auth.tenant_memberships tm
                            where tm.tenant_id = pg_temp.ctx_int('a') and tm.user_id = pg_temp.ctx_bigint('cond_new'))
      , 'in_group', exists(select 1 from auth.user_group_member ugm
                           where ugm.user_group_id = pg_temp.ctx_int('group') and ugm.user_id = pg_temp.ctx_bigint('cond_new'))))
    , '{"in_tenant": false, "in_group": false}'::jsonb, 'precondition: cond_new is in neither');

do $$
declare
    __actions jsonb := format('[
            {"action_type_code": "add_tenant_user",  "phase_code": "on_accept", "sequence": 0,
             "condition_code": "user_not_in_tenant"},
            {"action_type_code": "add_group_member", "phase_code": "on_accept", "sequence": 1,
             "condition_code": "user_not_in_group", "payload": {"user_group_id": %s}}
        ]', pg_temp.ctx_int('group'))::jsonb;
    __r record;
begin
    select ci.__invitation_id, ci.__uuid
    from auth.create_invitation('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-cond-1', pg_temp.ctx_int('a')
        , 'inv_target@test.com', _actions := __actions) ci
    into __r;
    perform pg_temp.ctx_set('cond_inv', __r.__invitation_id);
    perform pg_temp.ctx_set('cond_inv_uuid', __r.__uuid);

    select ci.__invitation_id, ci.__uuid
    from auth.create_invitation('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-cond-3', pg_temp.ctx_int('a')
        , 'fx_cond_new@test.com', _actions := __actions) ci
    into __r;
    perform pg_temp.ctx_set('cond_new_inv', __r.__invitation_id);
    perform pg_temp.ctx_set('cond_new_inv_uuid', __r.__uuid);
end $$;

do $$
begin
    perform auth.accept_invitation('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-cond-2'
        , pg_temp.ctx_get('cond_inv_uuid')::uuid, pg_temp.ctx_bigint('target'), _tenant_id := pg_temp.ctx_int('a'));
end $$;

do $$
begin
    perform auth.accept_invitation('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-cond-4'
        , pg_temp.ctx_get('cond_new_inv_uuid')::uuid, pg_temp.ctx_bigint('cond_new'), _tenant_id := pg_temp.ctx_int('a'));
end $$;

-- target: both conditions false, both actions skipped
select pg_temp.expect_eq(
    (select string_agg(ia.action_type_code || ':' || ia.status_code, ', ' order by ia.sequence)
     from auth.invitation_action ia where ia.invitation_id = pg_temp.ctx_bigint('cond_inv'))
    , 'add_tenant_user:skipped, add_group_member:skipped', 'target: both actions skipped (already in tenant and group)');

select pg_temp.expect_eq((select status_code from auth.invitation where invitation_id = pg_temp.ctx_bigint('cond_inv'))
    , 'completed', 'target: invitation completed with only skipped actions');

-- cond_new: both conditions true, both actions executed
select pg_temp.expect_eq(
    (select string_agg(ia.action_type_code || ':' || ia.status_code, ', ' order by ia.sequence)
     from auth.invitation_action ia where ia.invitation_id = pg_temp.ctx_bigint('cond_new_inv'))
    , 'add_tenant_user:completed, add_group_member:completed', 'cond_new: both actions executed');

select pg_temp.expect_eq(
    (select jsonb_build_object(
        'in_tenant', exists(select 1 from auth.tenant_memberships tm
                            where tm.tenant_id = pg_temp.ctx_int('a') and tm.user_id = pg_temp.ctx_bigint('cond_new'))
      , 'in_group', exists(select 1 from auth.user_group_member ugm
                           where ugm.user_group_id = pg_temp.ctx_int('group') and ugm.user_id = pg_temp.ctx_bigint('cond_new'))))
    , '{"in_tenant": true, "in_group": true}'::jsonb, 'cond_new: now in tenant A and in the group');

select pg_temp.expect_eq((select status_code from auth.invitation where invitation_id = pg_temp.ctx_bigint('cond_new_inv'))
    , 'completed', 'cond_new: invitation completed');
