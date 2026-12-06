-- ============================================================================
-- Backend creates invitation with on_create SMS action, receives the action back,
-- sends SMS, reports success
-- ============================================================================
do $$
declare
    __r record;
begin
    select ci.__invitation_id, ci.__uuid, ci.__on_create_actions
    from auth.create_invitation('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-sms-1', pg_temp.ctx_int('a'), '+420777123456'
        , _actions := '[
            {"action_type_code": "send_sms_invite", "phase_code": "on_create", "sequence": 0}
        ]'::jsonb
        , _message := 'Join our team!') ci
    into __r;

    perform pg_temp.ctx_set('sms_inv', __r.__invitation_id);
    perform pg_temp.ctx_set('sms_inv_uuid', __r.__uuid);
    perform pg_temp.ctx_set('sms_on_create', __r.__on_create_actions);
    perform pg_temp.ctx_set('sms_action', __r.__on_create_actions -> 0 ->> 'invitation_action_id');
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('uuid', uuid::text, 'tenant', tenant_id, 'email', target_email, 'status', status_code)
     from auth.invitation where invitation_id = pg_temp.ctx_bigint('sms_inv'))
    , jsonb_build_object('uuid', pg_temp.ctx_get('sms_inv_uuid'), 'tenant', pg_temp.ctx_int('a'), 'email', '+420777123456', 'status', 'pending')
    , 'Invitation created in tenant A, pending');

select pg_temp.expect_eq(jsonb_array_length(pg_temp.ctx_jsonb('sms_on_create')), 1, '1 on_create action returned to backend');

-- payload resolved from the action type's schema
select pg_temp.expect_eq(pg_temp.ctx_jsonb('sms_on_create') -> 0 -> 'payload' ->> 'mobile_phone', '+420777123456'
    , 'Payload mobile_phone resolved from target_email');

select pg_temp.expect_eq(pg_temp.ctx_jsonb('sms_on_create') -> 0 -> 'payload' ->> 'invitation_uuid', pg_temp.ctx_get('sms_inv_uuid')
    , 'Payload invitation_uuid resolved');

select pg_temp.expect_eq(pg_temp.ctx_jsonb('sms_on_create') -> 0 -> 'payload' ->> 'message', 'Join our team!'
    , 'Payload message resolved');

select pg_temp.expect_eq((pg_temp.ctx_jsonb('sms_on_create') -> 0 -> 'payload' ->> 'tenant_id')::integer, pg_temp.ctx_int('a')
    , 'Payload tenant_id resolved to tenant A');

select pg_temp.expect_eq((select status_code from auth.invitation_action where invitation_action_id = pg_temp.ctx_bigint('sms_action'))
    , 'processing', 'Action status is processing');

-- backend "sends the SMS" ... then reports success
do $$
begin
    perform unsecure.complete_invitation_action('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-sms-2', pg_temp.ctx_bigint('sms_action')
        , _result_data := '{"sms_provider_id": "msg-abc-123"}'::jsonb);
end $$;

select pg_temp.expect_eq((select status_code from auth.invitation_action where invitation_action_id = pg_temp.ctx_bigint('sms_action'))
    , 'completed', 'Action status is completed after backend reports success');

select pg_temp.expect_eq((select result_data ->> 'sms_provider_id' from auth.invitation_action where invitation_action_id = pg_temp.ctx_bigint('sms_action'))
    , 'msg-abc-123', 'Result data stored correctly');

-- never accepted, so the invitation waits
select pg_temp.expect_eq((select status_code from auth.invitation where invitation_id = pg_temp.ctx_bigint('sms_inv'))
    , 'pending', 'Invitation still pending (waiting for accept)');
