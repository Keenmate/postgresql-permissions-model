-- ============================================================================
-- Full end-to-end SMS flow — the "invite unregistered user" story
--
-- 1. Backend creates invitation from template (006) for unregistered user
-- 2. on_create: send_sms_invite returned to backend
-- 3. Backend sends SMS, reports success
-- 4. User registers (simulated by creating a new user_info)
-- 5. Backend accepts invitation with new user_id
-- 6. on_accept: add_tenant_user + add_group_member execute (conditions evaluated)
-- 7. Invitation completed
-- ============================================================================

-- step 1: invitation from the template for a new phone number
do $$
declare
    __r record;
begin
    perform pg_temp.ctx_int('tmpl');   -- the template from 006 must exist

    select ci.__invitation_id, ci.__uuid, ci.__on_create_actions
    from auth.create_invitation_from_template('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-e2e-1', pg_temp.ctx_int('a')
        , 'sms_group_invite', '+420111999888'
        , _payload_overrides := jsonb_build_object('user_group_id', pg_temp.ctx_int('group'))) ci
    into __r;

    perform pg_temp.ctx_set('e2e_inv', __r.__invitation_id);
    perform pg_temp.ctx_set('e2e_inv_uuid', __r.__uuid);
    perform pg_temp.ctx_set('e2e_on_create', __r.__on_create_actions);
end $$;

select pg_temp.expect_eq(
    (select tenant_id || ':' || template_code || ':' || status_code || ':' || uuid::text from auth.invitation
     where invitation_id = pg_temp.ctx_bigint('e2e_inv'))
    , pg_temp.ctx_get('a') || ':sms_group_invite:pending:' || pg_temp.ctx_get('e2e_inv_uuid'), 'Invitation created in tenant A from the template');

-- step 2: backend receives the SMS action
select pg_temp.expect_eq(jsonb_array_length(pg_temp.ctx_jsonb('e2e_on_create')), 1, 'SMS action returned');

-- step 3: backend sends the SMS and reports success
do $$
begin
    perform unsecure.complete_invitation_action('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-e2e-2'
        , (pg_temp.ctx_jsonb('e2e_on_create') -> 0 ->> 'invitation_action_id')::bigint
        , '{"provider": "twilio", "sid": "SM1234567890"}'::jsonb);
end $$;

select pg_temp.expect_eq((select status_code from auth.invitation_action
                          where invitation_action_id = (pg_temp.ctx_jsonb('e2e_on_create') -> 0 ->> 'invitation_action_id')::bigint)
    , 'completed', 'SMS action completed');

-- step 4: user registers
do $$
declare
    __new_user_id bigint;
begin
    insert into auth.user_info (created_by, updated_by, display_name, code, username, original_username, email, can_login)
    values ('svc_app', 'svc_app', 'New SMS User', 'new_sms_user', '+420111999888', '+420111999888', null, true)
    returning user_id into __new_user_id;

    perform pg_temp.ctx_set('new_user', __new_user_id);
end $$;

select pg_temp.expect_eq((select username from auth.user_info where user_id = pg_temp.ctx_bigint('new_user'))
    , '+420111999888', 'New user created');

-- step 5: backend accepts the invitation with the new user id
do $$
begin
    perform auth.accept_invitation('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-e2e-3'
        , pg_temp.ctx_get('e2e_inv_uuid')::uuid, pg_temp.ctx_bigint('new_user'), _tenant_id := pg_temp.ctx_int('a'));
end $$;

-- step 6: database actions executed
select pg_temp.expect_count('select 1 from auth.user_group_member ugm
        inner join auth.user_group ug on ug.user_group_id = ugm.user_group_id
    where ug.tenant_id = {a} and ug.code = ''tenant_members'' and ugm.user_id = {new_user}'
    , 1, 'User added to tenant A''s Tenant Members');

select pg_temp.expect_count('select 1 from auth.user_group_member where user_group_id = {group} and user_id = {new_user}'
    , 1, 'User added to group');

-- step 7: final state
select pg_temp.expect_eq((select status_code from auth.invitation where invitation_id = pg_temp.ctx_bigint('e2e_inv'))
    , 'completed', 'Invitation completed');

select pg_temp.expect_count('select 1 from auth.invitation_action where invitation_id = {e2e_inv} and status_code in (''pending'', ''processing'')'
    , 0, 'No actions pending or processing');
