-- ============================================================================
-- Revoke invitation — all actions skipped
-- ============================================================================
do $$
declare
    __inv_id bigint;
begin
    select ci.__invitation_id
    from auth.create_invitation('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-rev-1', 1, 'revoke_me@test.com'
        , _actions := '[
            {"action_type_code": "add_tenant_user", "phase_code": "on_accept", "sequence": 0},
            {"action_type_code": "notify_inviter",  "phase_code": "on_reject", "sequence": 0}
        ]'::jsonb) ci
    into __inv_id;

    perform pg_temp.ctx_set('rev_inv', __inv_id);

    perform auth.revoke_invitation('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-rev-2', __inv_id);
end $$;

select pg_temp.expect_eq((select status_code from auth.invitation where invitation_id = pg_temp.ctx_bigint('rev_inv'))
    , 'revoked', 'Invitation status is revoked');

select pg_temp.expect_count('select 1 from auth.invitation_action where invitation_id = {rev_inv} and status_code = ''skipped'''
    , 2, 'All 2 actions skipped');

-- ============================================================================
-- Accept expired invitation — should error
-- ============================================================================
do $$
begin
    -- already expired (1 second ago)
    perform pg_temp.ctx_set('exp_uuid',
        (select ci.__uuid
         from auth.create_invitation('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-exp-1', 1, 'expired@test.com'
             , _expires_at := now() - interval '1 second') ci));
end $$;

select pg_temp.expect_raises('select auth.accept_invitation(''svc_app'', {inviter}, ''inv-corr-exp-2'', ''{exp_uuid}''::uuid, {target})'
    , '39003', 'Expired invitation raises error 39003');

-- ============================================================================
-- Cannot accept already-rejected invitation
-- ============================================================================
do $$
declare
    __uuid uuid;
begin
    select ci.__uuid
    from auth.create_invitation('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-dbl-1', 1, 'double@test.com') ci
    into __uuid;

    perform pg_temp.ctx_set('dbl_uuid', __uuid);

    perform auth.reject_invitation('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-dbl-2', __uuid);
end $$;

select pg_temp.expect_raises('select auth.accept_invitation(''svc_app'', {inviter}, ''inv-corr-dbl-3'', ''{dbl_uuid}''::uuid, {target})'
    , '39002', 'Already-rejected invitation raises error 39002');
