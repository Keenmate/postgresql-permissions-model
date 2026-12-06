-- ============================================================================
-- get_invitations — list with filters
-- ============================================================================
select pg_temp.expect_true((select count(*) from auth.get_invitations('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-list', 1)) >= 3
    , 'Found at least 3 invitations for tenant 1');

select pg_temp.expect_true((select count(*) from auth.get_invitations('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-list', 1
                                , _status_code := 'completed')) >= 1
    , 'Found completed invitations');

select pg_temp.expect_true((select count(*) from auth.get_invitations('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-list', 1
                                , _target_email := '+420')) >= 1
    , 'Found invitations matching "+420"');

-- ============================================================================
-- get_invitation_actions — verify action details (invitation from 001)
-- ============================================================================
select pg_temp.expect_count('select 1 from auth.get_invitation_actions(''svc_app'', {inviter}, ''inv-corr-acts'', {inv_1})'
    , 2, 'Found 2 actions for invitation');

select pg_temp.expect_true(
    (select a.__phase_code is not null and a.__condition_code is not null
     from auth.get_invitation_actions('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-acts', pg_temp.ctx_bigint('inv_1')) a
     limit 1)
    , 'Actions have phase_code and condition_code');
