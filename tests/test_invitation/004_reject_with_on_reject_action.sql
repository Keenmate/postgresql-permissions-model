-- ============================================================================
-- Reject invitation — on_accept skipped, on_reject notifies inviter
-- ============================================================================
do $$
declare
    __inv_id bigint;
    __r      record;
begin
    select ci.__invitation_id
    from auth.create_invitation('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-rej-1', 1, 'someone@external.com'
        , _actions := '[
            {"action_type_code": "add_tenant_user", "phase_code": "on_accept", "sequence": 0},
            {"action_type_code": "notify_inviter",  "phase_code": "on_reject", "sequence": 0}
        ]'::jsonb
        , _message := 'Please join us') ci
    into __inv_id;

    perform pg_temp.ctx_set('rej_inv', __inv_id);

    select ri.__invitation_action_id, ri.__payload
    from auth.reject_invitation('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-rej-2'
        , (select uuid from auth.invitation where invitation_id = __inv_id)) ri
    into __r;

    perform pg_temp.ctx_set('rej_action', __r.__invitation_action_id);
    perform pg_temp.ctx_set('rej_payload', __r.__payload);
end $$;

select pg_temp.expect_true(pg_temp.ctx_get('rej_action') <> '', 'on_reject returned notify_inviter action');

-- payload has inviter info resolved from the schema
select pg_temp.expect_eq((pg_temp.ctx_jsonb('rej_payload') ->> 'inviter_user_id')::bigint, pg_temp.ctx_bigint('inviter')
    , 'Payload inviter_user_id resolved correctly');

select pg_temp.expect_eq(pg_temp.ctx_jsonb('rej_payload') ->> 'target_email', 'someone@external.com'
    , 'Payload target_email resolved correctly');

select pg_temp.expect_count('select 1 from auth.invitation_action
    where invitation_id = {rej_inv} and phase_code = ''on_accept'' and status_code = ''skipped'''
    , 1, 'on_accept action was skipped');

select pg_temp.expect_eq((select status_code from auth.invitation where invitation_id = pg_temp.ctx_bigint('rej_inv'))
    , 'rejected', 'Invitation status is rejected');

-- backend handles the notification, reports success
do $$
begin
    perform unsecure.complete_invitation_action('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-rej-3', pg_temp.ctx_bigint('rej_action'));
end $$;

select pg_temp.expect_eq((select status_code from auth.invitation_action where invitation_action_id = pg_temp.ctx_bigint('rej_action'))
    , 'completed', 'notify_inviter action completed');
