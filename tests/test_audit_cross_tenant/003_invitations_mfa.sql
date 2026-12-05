-- ============================================================================
-- Invitations, invitation templates and MFA policies of tenant A, called by
-- admin_b with _tenant_id = B. Global templates and policies (tenant_id null)
-- are managed from tenant 1 only.
-- ============================================================================
select pg_temp.expect_raises('select * from auth.get_invitation_actions(''t'', {admin_b_id}, ''c'', {inv_a_id}, {b_id})'
    , '39001', 'get_invitation_actions');
select pg_temp.expect_raises('select * from auth.accept_invitation(''t'', {admin_b_id}, ''c'', ''{inv_a_uuid}''::uuid, {admin_b_id}, null, {b_id})'
    , '39001', 'accept_invitation');
select pg_temp.expect_raises('select * from auth.reject_invitation(''t'', {admin_b_id}, ''c'', ''{inv_a_uuid}''::uuid, null, {b_id})'
    , '39001', 'reject_invitation');
select pg_temp.expect_raises('select auth.revoke_invitation(''t'', {admin_b_id}, ''c'', {inv_a_id}, null, {b_id})'
    , '39001', 'revoke_invitation');

select pg_temp.expect_raises('select auth.update_invitation_template(''t'', {admin_b_id}, ''c'', {tmpl_a_id}, ''hijacked'', _tenant_id := {b_id})'
    , '39006', 'update_invitation_template (A)');
select pg_temp.expect_raises('select auth.update_invitation_template(''t'', {admin_b_id}, ''c'', {tmpl_g_id}, ''hijacked'', _tenant_id := {b_id})'
    , '39006', 'update_invitation_template (global)');
select pg_temp.expect_raises('select auth.delete_invitation_template(''t'', {admin_b_id}, ''c'', {tmpl_a_id}, null, {b_id})'
    , '39006', 'delete_invitation_template (A)');
select pg_temp.expect_raises('select auth.delete_invitation_template(''t'', {admin_b_id}, ''c'', {tmpl_g_id}, null, {b_id})'
    , '39006', 'delete_invitation_template (global)');

select pg_temp.expect_raises('select auth.delete_mfa_policy(''t'', {admin_b_id}, ''c'', {mfa_a_id}, null, {b_id})'
    , '38007', 'delete_mfa_policy');
select pg_temp.expect_raises('select * from auth.create_mfa_policy(''t'', {admin_b_id}, ''c'', {b_id}, {ga_id}, null, true)'
    , '33011', 'create_mfa_policy (A''s group)');
select pg_temp.expect_raises('select * from auth.create_mfa_policy(''t'', {admin_b_id}, ''c'', null, null, null, true)'
    , '32001', 'create_mfa_policy (global, from B)');

select pg_temp.expect_eq((select status_code from auth.invitation where invitation_id = pg_temp.ctx_bigint('inv_a_id')), 'pending'
    , 'A''s invitation is still pending');
select pg_temp.expect_count('select from auth.invitation_template where template_id in ({tmpl_a_id}, {tmpl_g_id}) and title <> ''hijacked'''
    , 2, 'A''s and the global template are unchanged');
select pg_temp.expect_count('select from auth.mfa_policy where mfa_policy_id = {mfa_a_id}', 1, 'A''s MFA policy still exists');
select pg_temp.expect_count('select from auth.mfa_policy where user_group_id = {ga_id} or (tenant_id is null and created_by = ''t'')'
    , 0, 'no MFA policy created for A''s group or globally');

-- ============================================================================
-- Own tenant still works: admin_b revokes an invitation of B
-- ============================================================================
do $$
declare
    __admin_b_id    bigint := pg_temp.ctx_bigint('admin_b_id');
    __b_id          int    := pg_temp.ctx_int('b_id');
    __invitation_id bigint;
begin
    select i.__invitation_id from auth.create_invitation('t', __admin_b_id, 'c', __b_id, 'audit02_b_target@example.com') i into __invitation_id;
    perform auth.revoke_invitation('t', __admin_b_id, 'c', __invitation_id, null, __b_id);

    perform pg_temp.expect_eq((select status_code from auth.invitation where invitation_id = __invitation_id), 'revoked'
        , 'own tenant: invitation created and revoked');
end $$;
