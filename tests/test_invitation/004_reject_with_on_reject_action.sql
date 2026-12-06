-- ============================================================================
-- Reject invitation - on_accept skipped, on_reject notifies inviter
-- ============================================================================
do $$
declare
    __r record;
begin
    select ci.__invitation_id, ci.__uuid
    from auth.create_invitation('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-rej-1', pg_temp.ctx_int('a'), 'someone@external.com'
        , _actions := '[
            {"action_type_code": "add_tenant_user", "phase_code": "on_accept", "sequence": 0},
            {"action_type_code": "notify_inviter",  "phase_code": "on_reject", "sequence": 0}
        ]'::jsonb
        , _message := 'Please join us') ci
    into __r;

    perform pg_temp.ctx_set('rej_inv', __r.__invitation_id);
    perform pg_temp.ctx_set('rej_uuid', __r.__uuid);
end $$;

do $$
declare
    __r record;
begin
    select ri.__invitation_action_id, ri.__action_type_code, ri.__payload
    from auth.reject_invitation('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-rej-2'
        , pg_temp.ctx_get('rej_uuid')::uuid, _tenant_id := pg_temp.ctx_int('a')) ri
    into __r;

    perform pg_temp.ctx_set('rej_action', __r.__invitation_action_id);
    perform pg_temp.ctx_set('rej_action_type', __r.__action_type_code);
    perform pg_temp.ctx_set('rej_payload', __r.__payload);
end $$;

select pg_temp.expect_eq(
    (select ia.invitation_id || ':' || ia.phase_code from auth.invitation_action ia
     where ia.invitation_action_id = pg_temp.ctx_bigint('rej_action'))
    || ':' || pg_temp.ctx_get('rej_action_type')
    , pg_temp.ctx_get('rej_inv') || ':on_reject:notify_inviter', 'on_reject returned the notify_inviter action');

-- payload has inviter info resolved from the schema
select pg_temp.expect_eq((pg_temp.ctx_jsonb('rej_payload') ->> 'inviter_user_id')::bigint, pg_temp.ctx_bigint('inviter')
    , 'Payload inviter_user_id resolved correctly');

select pg_temp.expect_eq(pg_temp.ctx_jsonb('rej_payload') ->> 'target_email', 'someone@external.com'
    , 'Payload target_email resolved correctly');

select pg_temp.expect_eq(
    (select string_agg(ia.action_type_code, ', ') from auth.invitation_action ia
     where ia.invitation_id = pg_temp.ctx_bigint('rej_inv') and ia.phase_code = 'on_accept' and ia.status_code = 'skipped')
    , 'add_tenant_user', 'on_accept action was skipped');

select pg_temp.expect_eq(
    (select status_code || ':' || (rejected_at is not null)::text from auth.invitation where invitation_id = pg_temp.ctx_bigint('rej_inv'))
    , 'rejected:true', 'Invitation status is rejected, rejected_at set');

-- backend handles the notification, reports success
do $$
begin
    perform unsecure.complete_invitation_action('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-rej-3', pg_temp.ctx_bigint('rej_action'));
end $$;

select pg_temp.expect_eq((select status_code from auth.invitation_action where invitation_action_id = pg_temp.ctx_bigint('rej_action'))
    , 'completed', 'notify_inviter action completed');
