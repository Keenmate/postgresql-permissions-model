-- ============================================================================
-- Template-based invitation — create template, invite from template
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('tmpl',
        (select t.__template_id
         from auth.create_invitation_template('test_inv', pg_temp.ctx_bigint('inviter'), 'inv-corr-tmpl-1', pg_temp.ctx_int('a')
             , 'sms_group_invite', 'SMS Group Invitation'
             , _description := 'Invite user to a group via SMS'
             , _default_message := 'You have been invited!'
             , _actions := '[
                 {"action_type_code": "send_sms_invite",  "phase_code": "on_create", "sequence": 0, "is_required": false},
                 {"action_type_code": "add_tenant_user",  "phase_code": "on_accept", "sequence": 0,
                  "condition_code": "user_not_in_tenant"},
                 {"action_type_code": "add_group_member", "phase_code": "on_accept", "sequence": 1,
                  "condition_code": "user_not_in_group", "payload_template": {}},
                 {"action_type_code": "notify_inviter",   "phase_code": "on_reject", "sequence": 0}
             ]'::jsonb) t));
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('tenant', tenant_id, 'code', code, 'title', title, 'message', default_message, 'active', is_active)
     from auth.invitation_template where template_id = pg_temp.ctx_int('tmpl'))
    , jsonb_build_object('tenant', pg_temp.ctx_int('a'), 'code', 'sms_group_invite', 'title', 'SMS Group Invitation'
                       , 'message', 'You have been invited!', 'active', true)
    , 'Template created in tenant A');

select pg_temp.expect_eq(
    (select string_agg(phase_code || ':' || sequence || ':' || action_type_code, ', ' order by phase_code, sequence)
     from auth.invitation_template_action where template_id = pg_temp.ctx_int('tmpl'))
    , 'on_accept:0:add_tenant_user, on_accept:1:add_group_member, on_create:0:send_sms_invite, on_reject:0:notify_inviter'
    , '4 template actions created');

-- invitation from the template with a dynamic payload (group id)
do $$
declare
    __r record;
begin
    select ci.__invitation_id, ci.__on_create_actions
    from auth.create_invitation_from_template('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-tmpl-2', pg_temp.ctx_int('a')
        , 'sms_group_invite', '+420555666777'
        , _message := 'Custom message overrides default'
        , _payload_overrides := jsonb_build_object('user_group_id', pg_temp.ctx_int('group'))) ci
    into __r;

    perform pg_temp.ctx_set('tmpl_inv', __r.__invitation_id);
    perform pg_temp.ctx_set('tmpl_on_create', __r.__on_create_actions);
end $$;

select pg_temp.expect_eq(
    (select tenant_id || ':' || template_code || ':' || status_code from auth.invitation where invitation_id = pg_temp.ctx_bigint('tmpl_inv'))
    , pg_temp.ctx_get('a') || ':sms_group_invite:pending', 'Invitation created from template in tenant A, template_code stored');

select pg_temp.expect_eq((select message from auth.invitation where invitation_id = pg_temp.ctx_bigint('tmpl_inv'))
    , 'Custom message overrides default', 'Custom message overrode template default');

-- on_create returned the SMS action with resolved payload
select pg_temp.expect_eq(
    jsonb_build_object('actions', jsonb_array_length(pg_temp.ctx_jsonb('tmpl_on_create'))
                     , 'mobile_phone', pg_temp.ctx_jsonb('tmpl_on_create') -> 0 -> 'payload' ->> 'mobile_phone')
    , jsonb_build_object('actions', 1, 'mobile_phone', '+420555666777')
    , 'SMS payload mobile_phone resolved from template');

select pg_temp.expect_eq(
    jsonb_build_object('actions', jsonb_array_length(pg_temp.ctx_jsonb('tmpl_on_create'))
                     , 'message', pg_temp.ctx_jsonb('tmpl_on_create') -> 0 -> 'payload' ->> 'message')
    , jsonb_build_object('actions', 1, 'message', 'Custom message overrides default')
    , 'SMS payload message = custom override');

do $$
begin
    perform unsecure.complete_invitation_action('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-tmpl-3'
        , (pg_temp.ctx_jsonb('tmpl_on_create') -> 0 ->> 'invitation_action_id')::bigint);
end $$;

select pg_temp.expect_count('select 1 from auth.invitation_action
    where invitation_id = {tmpl_inv} and action_type_code = ''add_group_member'' and (payload ->> ''user_group_id'')::integer = {group}'
    , 1, 'user_group_id merged into add_group_member payload from overrides');
