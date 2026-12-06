-- ============================================================================
-- get_invitations — list with filters
-- ============================================================================
-- every list is limited to this suite's inviter, so other invitations don't count
select pg_temp.expect_eq(
    (select string_agg(i.__target_email || ':' || i.__status_code, ', ' order by i.__invitation_id)
     from auth.get_invitations('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-list', 1
         , _inviter_user_id := pg_temp.ctx_bigint('inviter')) i)
    , 'inv_target@test.com:completed, +420777123456:pending, +420999888777:failed, +420111222333:completed, '
      'someone@external.com:rejected, inv_target@test.com:completed, +420555666777:pending, revoke_me@test.com:revoked, '
      'expired@test.com:pending, double@test.com:rejected'
    , 'the inviter''s 10 invitations (001-007), with their status');

select pg_temp.expect_eq(
    (select string_agg(i.__target_email, ', ' order by i.__invitation_id)
     from auth.get_invitations('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-list', 1
         , _status_code := 'completed', _inviter_user_id := pg_temp.ctx_bigint('inviter')) i)
    , 'inv_target@test.com, +420111222333, inv_target@test.com', 'status filter: only the 3 completed invitations');

select pg_temp.expect_eq(
    (select string_agg(i.__target_email, ', ' order by i.__invitation_id)
     from auth.get_invitations('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-list', 1
         , _target_email := '+420', _inviter_user_id := pg_temp.ctx_bigint('inviter')) i)
    , '+420777123456, +420999888777, +420111222333, +420555666777', 'email filter: only the 4 invitations matching "+420"');

-- ============================================================================
-- get_invitation_actions — verify action details (invitation from 001)
-- ============================================================================
select pg_temp.expect_count('select 1 from auth.get_invitation_actions(''svc_app'', {inviter}, ''inv-corr-acts'', {inv_1})'
    , 2, 'Found 2 actions for invitation');

select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('type', a.__action_type_code, 'phase', a.__phase_code, 'condition', a.__condition_code)
                      order by a.__sequence)
     from auth.get_invitation_actions('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-acts', pg_temp.ctx_bigint('inv_1')) a)
    , '[{"type": "add_tenant_user", "phase": "on_accept", "condition": "user_not_in_tenant"}
        , {"type": "add_group_member", "phase": "on_accept", "condition": "always"}]'::jsonb
    , 'Actions have their phase_code and condition_code, in sequence order');

-- ============================================================================
-- a caller without invitations.get_all_invitations is refused (target holds no permission)
-- ============================================================================
select pg_temp.expect_raises('select * from auth.get_invitations(''svc_app'', {target}, ''inv-corr-list-denied'', 1)'
    , '32001', 'a user without invitations.get_all_invitations cannot list tenant 1''s invitations');
