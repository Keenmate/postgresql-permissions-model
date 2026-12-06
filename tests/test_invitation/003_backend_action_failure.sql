-- ============================================================================
-- Backend reports a REQUIRED on_create action failure — invitation fails
-- ============================================================================
do $$
declare
    __r record;
begin
    select ci.__invitation_id, ci.__on_create_actions
    from auth.create_invitation('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-fail-1', 1, '+420999888777'
        , _actions := format('[
            {"action_type_code": "send_sms_invite",  "phase_code": "on_create", "sequence": 0, "is_required": true},
            {"action_type_code": "add_group_member", "phase_code": "on_accept", "sequence": 1, "payload": {"user_group_id": %s}}
        ]', pg_temp.ctx_int('group'))::jsonb
        , _message := 'This will fail') ci
    into __r;

    perform pg_temp.ctx_set('req_inv', __r.__invitation_id);
    perform pg_temp.ctx_set('req_action', __r.__on_create_actions -> 0 ->> 'invitation_action_id');
end $$;

select pg_temp.expect_true(pg_temp.ctx_get('req_action') <> '', 'SMS action returned');

do $$
begin
    perform unsecure.fail_invitation_action('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-fail-2'
        , pg_temp.ctx_bigint('req_action'), 'SMS gateway timeout: provider unreachable');
end $$;

select pg_temp.expect_eq((select status_code from auth.invitation_action where invitation_action_id = pg_temp.ctx_bigint('req_action'))
    , 'failed', 'SMS action marked as failed');

select pg_temp.expect_eq((select error_message from auth.invitation_action where invitation_action_id = pg_temp.ctx_bigint('req_action'))
    , 'SMS gateway timeout: provider unreachable', 'Error message stored correctly');

select pg_temp.expect_eq((select status_code from auth.invitation where invitation_id = pg_temp.ctx_bigint('req_inv'))
    , 'failed', 'Invitation status is failed (required action failed)');

-- ============================================================================
-- Backend reports a NON-REQUIRED on_create action failure — invitation stays
-- pending and can still be accepted
-- ============================================================================
do $$
declare
    __r record;
begin
    select ci.__invitation_id, ci.__on_create_actions
    from auth.create_invitation('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-opt-1', 1, '+420111222333'
        , _actions := format('[
            {"action_type_code": "send_sms_invite",  "phase_code": "on_create", "sequence": 0, "is_required": false},
            {"action_type_code": "add_group_member", "phase_code": "on_accept", "sequence": 0,
             "condition_code": "user_not_in_group", "payload": {"user_group_id": %s}}
        ]', pg_temp.ctx_int('group'))::jsonb
        , _message := 'SMS optional') ci
    into __r;

    perform pg_temp.ctx_set('opt_inv', __r.__invitation_id);

    -- backend fails the SMS, but it's not required
    perform unsecure.fail_invitation_action('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-opt-2'
        , (__r.__on_create_actions -> 0 ->> 'invitation_action_id')::bigint, 'SMS provider down');
end $$;

select pg_temp.expect_eq((select status_code from auth.invitation where invitation_id = pg_temp.ctx_bigint('opt_inv'))
    , 'pending', 'Invitation still pending after non-required action failure');

-- accept: on_accept actions still work
do $$
begin
    perform auth.accept_invitation('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-opt-3'
        , (select uuid from auth.invitation where invitation_id = pg_temp.ctx_bigint('opt_inv')), pg_temp.ctx_bigint('target'));
end $$;

select pg_temp.expect_true(exists(select 1 from auth.user_group_member
                                  where user_group_id = pg_temp.ctx_int('group') and user_id = pg_temp.ctx_bigint('target'))
    , 'Target added to group despite earlier SMS failure');

select pg_temp.expect_eq((select status_code from auth.invitation where invitation_id = pg_temp.ctx_bigint('opt_inv'))
    , 'completed', 'Invitation completed (non-required failure + successful accept)');
