-- ============================================================================
-- admin_b holds every users.* / mfa.* permission in tenant B only. Changing a
-- user's global state is rejected with 32001 and nothing changes.
-- ============================================================================
select pg_temp.expect_raises('select * from auth.lock_user(''t'', {admin_b}, ''c'', {target}, null, {b})', '32001', 'lock_user');
select pg_temp.expect_raises('select * from auth.unlock_user(''t'', {admin_b}, ''c'', {target}, null, {b})', '32001', 'unlock_user');
select pg_temp.expect_raises('select * from auth.disable_user(''t'', {admin_b}, ''c'', {target}, null, {b})', '32001', 'disable_user');
select pg_temp.expect_raises('select * from auth.enable_user(''t'', {admin_b}, ''c'', {target}, null, {b})', '32001', 'enable_user');
select pg_temp.expect_raises('select * from auth.update_user_password(''t'', {admin_b}, ''c'', {target}, ''new-hash'', null, null, {b})'
    , '32001', 'update_user_password');
select pg_temp.expect_raises('select * from auth.disable_user_identity(''t'', {admin_b}, ''c'', {target}, ''email'', null, {b})'
    , '32001', 'disable_user_identity');
select pg_temp.expect_raises('select * from auth.enable_user_identity(''t'', {admin_b}, ''c'', {target}, ''email'', null, {b})'
    , '32001', 'enable_user_identity');
select pg_temp.expect_raises('select auth.verify_user_identity(''t'', {admin_b}, ''c'', {target}, ''email'', null, {b})'
    , '32001', 'verify_user_identity');
select pg_temp.expect_raises('select * from auth.create_user_identity_link(''t'', {admin_b}, ''c'', {target}, ''email'', ''auditd04_other@example.com'', _tenant_id := {b})'
    , '32001', 'create_user_identity_link');
select pg_temp.expect_raises('select * from auth.update_user_data(''t'', {admin_b}, ''c'', {target}, ''Hijacked'', _tenant_id := {b})'
    , '32001', 'update_user_data');
select pg_temp.expect_raises('select * from auth.update_user_preferences(''t'', {admin_b}, ''c'', {target}, ''{"theme": "x"}'', {b})'
    , '32001', 'update_user_preferences');
select pg_temp.expect_raises('select * from auth.enroll_mfa(''t'', {admin_b}, ''c'', {target}, ''totp'', ''secret'', null, {b})'
    , '32001', 'enroll_mfa');
select pg_temp.expect_raises('select auth.confirm_mfa_enrollment(''t'', {admin_b}, ''c'', {target}, ''totp'', true, null, {b})'
    , '32001', 'confirm_mfa_enrollment');
select pg_temp.expect_raises('select auth.disable_mfa(''t'', {admin_b}, ''c'', {target}, ''totp'', null, {b})'
    , '32001', 'disable_mfa');
select pg_temp.expect_raises('select * from auth.reset_mfa(''t'', {admin_b}, ''c'', {target}, ''totp'', null, {b})'
    , '32001', 'reset_mfa');
select pg_temp.expect_raises('select * from auth.create_blacklist_user(''t'', {admin_b}, ''c'', ''auditd04_banned2'', _tenant_id := {b})'
    , '32001', 'create_blacklist_user');
select pg_temp.expect_raises('select * from auth.delete_blacklist_user(''t'', {admin_b}, ''c'', {blacklist}, {b})'
    , '32001', 'delete_blacklist_user');
select pg_temp.expect_raises('select * from auth.delete_user_info(''t'', {admin_b}, ''c'', {target}, {b})'
    , '32001', 'delete_user_info');

-- nothing changed
select pg_temp.expect_eq(
    (select jsonb_build_object('active', is_active, 'locked', is_locked) from auth.user_info where user_id = pg_temp.ctx_bigint('target'))
    , '{"active": true, "locked": false}'::jsonb, 'target is still active and unlocked');
select pg_temp.expect_eq(
    (select password_hash from auth.user_identity where user_id = pg_temp.ctx_bigint('target') and provider_code = 'email')
    , 'hash', 'target password unchanged');
select pg_temp.expect_count('select from auth.user_mfa where user_id = {target}', 0, 'no MFA enrollment for target');
select pg_temp.expect_eq(
    jsonb_build_object('entry', exists(select from auth.user_blacklist where blacklist_id = pg_temp.ctx_bigint('blacklist'))
        , 'banned2', exists(select from auth.user_blacklist where username = 'auditd04_banned2'))
    , '{"entry": true, "banned2": false}'::jsonb, 'blacklist unchanged');
