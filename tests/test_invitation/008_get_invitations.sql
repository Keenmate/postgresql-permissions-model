-- ============================================================================
-- get_invitations - list with filters, own tenant (invitations.get_invitations in A)
-- ============================================================================
select pg_temp.expect_eq(
    (select string_agg(i.__target_email || ':' || i.__status_code, ', ' order by i.__invitation_id)
     from auth.get_invitations('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-list', pg_temp.ctx_int('a')) i)
    , 'inv_target@test.com:completed, +420777123456:pending, +420999888777:failed, +420111222333:completed, '
      'someone@external.com:rejected, inv_target@test.com:completed, fx_cond_new@test.com:completed, '
      '+420555666777:pending, revoke_me@test.com:revoked, expired@test.com:pending, double@test.com:rejected'
    , 'the inviter lists tenant A''s 11 invitations (001-007), with their status');

select pg_temp.expect_eq(
    (select string_agg(distinct i.__tenant_id || ':' || i.__inviter_user_id, ', ')
     from auth.get_invitations('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-list', pg_temp.ctx_int('a')) i)
    , pg_temp.ctx_get('a') || ':' || pg_temp.ctx_get('inviter'), 'every listed invitation is tenant A''s, by the inviter');

select pg_temp.expect_eq(
    (select string_agg(i.__target_email, ', ' order by i.__invitation_id)
     from auth.get_invitations('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-list', pg_temp.ctx_int('a')
         , _status_code := 'completed') i)
    , 'inv_target@test.com, +420111222333, inv_target@test.com, fx_cond_new@test.com', 'status filter: only the 4 completed invitations');

select pg_temp.expect_eq(
    (select string_agg(i.__target_email, ', ' order by i.__invitation_id)
     from auth.get_invitations('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-list', pg_temp.ctx_int('a')
         , _target_email := '+420') i)
    , '+420777123456, +420999888777, +420111222333, +420555666777', 'email filter: only the 4 invitations matching "+420"');

-- a reader holding only invitations.get_invitations in A sees the same list
select pg_temp.expect_eq(
    (select count(*)
     from auth.get_invitations('svc_app', pg_temp.ctx_bigint('reader'), 'inv-corr-list', pg_temp.ctx_int('a')) i)
    , 11::bigint, 'reader (invitations.get_invitations only) lists tenant A''s 11 invitations');

-- ============================================================================
-- get_invitations from tenant 1 (invitations.get_all_invitations)
-- ============================================================================
select pg_temp.expect_eq(
    (select string_agg(i.__target_email, ', ' order by i.__invitation_id)
     from auth.get_invitations('svc_app', pg_temp.ctx_bigint('lister'), 'inv-corr-list-all', 1
         , _target_tenant_id := pg_temp.ctx_int('a'), _status_code := 'rejected') i)
    , 'someone@external.com, double@test.com', 'tenant-1 lister reads tenant A''s rejected invitations');

select pg_temp.expect_raises('select * from auth.get_invitations(''svc_app'', {inviter}, ''inv-corr-list-denied'', 1)'
    , '32001', 'the inviter (no invitations.get_all_invitations in tenant 1) cannot list every tenant''s invitations');

select pg_temp.expect_raises('select * from auth.get_invitations(''svc_app'', {lister}, ''inv-corr-list-denied'', {a})'
    , '32001', 'the tenant-1 lister holds nothing in tenant A and cannot list as tenant A');

select pg_temp.expect_raises('select * from auth.get_invitations(''svc_app'', {nobody}, ''inv-corr-list-denied'', {a})'
    , '32001', 'a tenant-A user without invitations.get_invitations is refused');

-- ============================================================================
-- get_invitation_actions - verify action details (invitation from 001)
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('type', a.__action_type_code, 'phase', a.__phase_code, 'condition', a.__condition_code
                                       , 'status', a.__status_code, 'required', a.__is_required)
                      order by a.__sequence)
     from auth.get_invitation_actions('svc_app', pg_temp.ctx_bigint('reader'), 'inv-corr-acts', pg_temp.ctx_bigint('inv_1')
         , _tenant_id := pg_temp.ctx_int('a')) a)
    , '[{"type": "add_tenant_user", "phase": "on_accept", "condition": "user_not_in_tenant", "status": "completed", "required": true}
        , {"type": "add_group_member", "phase": "on_accept", "condition": "always", "status": "completed", "required": true}]'::jsonb
    , 'Actions have their phase, condition, status and is_required, in sequence order');

select pg_temp.expect_raises('select * from auth.get_invitation_actions(''svc_app'', {nobody}, ''inv-corr-acts-denied'', {inv_1}, _tenant_id := {a})'
    , '32001', 'a tenant-A user without invitations.get_invitations cannot read the actions');

-- ============================================================================
-- the reader (get_invitations only) cannot change anything
-- ============================================================================
select pg_temp.expect_raises('select * from auth.create_invitation(''svc_app'', {reader}, ''inv-corr-deny'', {a}, ''deny@test.com'')'
    , '32001', 'reader cannot create an invitation (invitations.create_invitation)');

select pg_temp.expect_raises('select * from auth.create_invitation_from_template(''svc_app'', {reader}, ''inv-corr-deny'', {a}, ''sms_group_invite'', ''+420000000001'')'
    , '32001', 'reader cannot create an invitation from a template (invitations.create_invitation)');

select pg_temp.expect_raises('select * from auth.accept_invitation(''svc_app'', {reader}, ''inv-corr-deny'', ''{exp_uuid}''::uuid, {reader}, _tenant_id := {a})'
    , '32001', 'reader cannot accept an invitation (invitations.accept_invitation)');

select pg_temp.expect_raises('select * from auth.reject_invitation(''svc_app'', {reader}, ''inv-corr-deny'', ''{exp_uuid}''::uuid, _tenant_id := {a})'
    , '32001', 'reader cannot reject an invitation (invitations.reject_invitation)');

select pg_temp.expect_raises('select auth.revoke_invitation(''svc_app'', {reader}, ''inv-corr-deny'', {sms_inv}, _tenant_id := {a})'
    , '32001', 'reader cannot revoke an invitation (invitations.revoke_invitation)');

select pg_temp.expect_raises('select * from auth.create_invitation_template(''svc_app'', {reader}, ''inv-corr-deny'', {a}, ''deny_tmpl'', ''Deny'')'
    , '32001', 'reader cannot create a template (invitations.manage_templates)');

select pg_temp.expect_raises('select auth.update_invitation_template(''svc_app'', {reader}, ''inv-corr-deny'', {tmpl}, _title := ''x'', _tenant_id := {a})'
    , '32001', 'reader cannot update a template (invitations.manage_templates)');

select pg_temp.expect_raises('select auth.delete_invitation_template(''svc_app'', {reader}, ''inv-corr-deny'', {tmpl}, _tenant_id := {a})'
    , '32001', 'reader cannot delete a template (invitations.manage_templates)');

select pg_temp.expect_eq(
    (select string_agg(status_code, ', ' order by invitation_id) from auth.invitation
     where invitation_id in (pg_temp.ctx_bigint('sms_inv'))
        or uuid = pg_temp.ctx_get('exp_uuid')::uuid)
    , 'pending, pending', 'the refused calls changed nothing (sms and expired invitations still pending)');
