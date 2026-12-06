-- ============================================================================
-- Revoke invitation - all actions skipped
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('rev_inv',
        (select ci.__invitation_id
         from auth.create_invitation('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-rev-1', pg_temp.ctx_int('a'), 'revoke_me@test.com'
             , _actions := '[
                 {"action_type_code": "add_tenant_user", "phase_code": "on_accept", "sequence": 0},
                 {"action_type_code": "notify_inviter",  "phase_code": "on_reject", "sequence": 0}
             ]'::jsonb) ci));
end $$;

select pg_temp.expect_ok('select auth.revoke_invitation(''svc_app'', {inviter}, ''inv-corr-rev-2'', {rev_inv}, _tenant_id := {a})'
    , 'the inviter revokes the invitation in tenant A');

select pg_temp.expect_eq(
    (select status_code || ':' || (revoked_at is not null)::text from auth.invitation where invitation_id = pg_temp.ctx_bigint('rev_inv'))
    , 'revoked:true', 'Invitation status is revoked, revoked_at set');

select pg_temp.expect_eq(
    (select string_agg(action_type_code || ':' || status_code, ', ' order by phase_code)
     from auth.invitation_action where invitation_id = pg_temp.ctx_bigint('rev_inv'))
    , 'add_tenant_user:skipped, notify_inviter:skipped', 'Both actions skipped');

-- ============================================================================
-- Accept expired invitation - should error
-- ============================================================================
do $$
begin
    -- already expired (1 second ago)
    perform pg_temp.ctx_set('exp_uuid',
        (select ci.__uuid
         from auth.create_invitation('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-exp-1', pg_temp.ctx_int('a'), 'expired@test.com'
             , _expires_at := now() - interval '1 second') ci));
end $$;

select pg_temp.expect_raises('select auth.accept_invitation(''svc_app'', {inviter}, ''inv-corr-exp-2'', ''{exp_uuid}''::uuid, {target}, _tenant_id := {a})'
    , '39003', 'Expired invitation raises error 39003');

-- ============================================================================
-- Cannot accept already-rejected invitation
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('dbl_uuid',
        (select ci.__uuid
         from auth.create_invitation('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-dbl-1', pg_temp.ctx_int('a'), 'double@test.com') ci));
end $$;

do $$
begin
    perform auth.reject_invitation('svc_app', pg_temp.ctx_bigint('inviter'), 'inv-corr-dbl-2'
        , pg_temp.ctx_get('dbl_uuid')::uuid, _tenant_id := pg_temp.ctx_int('a'));
end $$;

select pg_temp.expect_raises('select auth.accept_invitation(''svc_app'', {inviter}, ''inv-corr-dbl-3'', ''{dbl_uuid}''::uuid, {target}, _tenant_id := {a})'
    , '39002', 'Already-rejected invitation raises error 39002');
