-- ============================================================================
-- sysadmin holds the same permissions in tenant 1: every call works, also
-- when the app passes _tenant_id = B. The target changes its own password,
-- profile and identity link without any permission.
-- ============================================================================
select pg_temp.expect_ok('select * from auth.lock_user(''t'', {sysadmin}, ''c'', {target}, null, {b})', 'tenant 1: lock_user');
select pg_temp.expect_ok('select * from auth.unlock_user(''t'', {sysadmin}, ''c'', {target}, null, {b})', 'tenant 1: unlock_user');
select pg_temp.expect_ok('select * from auth.disable_user(''t'', {sysadmin}, ''c'', {target}, null, {b})', 'tenant 1: disable_user');
select pg_temp.expect_ok('select * from auth.enable_user(''t'', {sysadmin}, ''c'', {target}, null, {b})', 'tenant 1: enable_user');
select pg_temp.expect_ok('select * from auth.update_user_password(''t'', {sysadmin}, ''c'', {target}, ''admin-hash'', null, null, {b})'
    , 'tenant 1: update_user_password');
select pg_temp.expect_ok('select * from auth.disable_user_identity(''t'', {sysadmin}, ''c'', {target}, ''email'', null, {b})'
    , 'tenant 1: disable_user_identity');
select pg_temp.expect_ok('select * from auth.enable_user_identity(''t'', {sysadmin}, ''c'', {target}, ''email'', null, {b})'
    , 'tenant 1: enable_user_identity');
select pg_temp.expect_ok('select * from auth.update_user_data(''t'', {sysadmin}, ''c'', {target}, ''Admin'', _tenant_id := {b})'
    , 'tenant 1: update_user_data');
select pg_temp.expect_ok('select * from auth.enroll_mfa(''t'', {sysadmin}, ''c'', {target}, ''totp'', ''secret'', null, {b})'
    , 'tenant 1: enroll_mfa');
select pg_temp.expect_ok('select auth.confirm_mfa_enrollment(''t'', {sysadmin}, ''c'', {target}, ''totp'', true, null, {b})'
    , 'tenant 1: confirm_mfa_enrollment');
select pg_temp.expect_ok('select * from auth.reset_mfa(''t'', {sysadmin}, ''c'', {target}, ''totp'', null, {b})'
    , 'tenant 1: reset_mfa');
select pg_temp.expect_ok('select * from auth.create_blacklist_user(''t'', {sysadmin}, ''c'', ''auditd04_banned2'', _tenant_id := {b})'
    , 'tenant 1: create_blacklist_user');
select pg_temp.expect_ok('select * from auth.delete_blacklist_user(''t'', {sysadmin}, ''c'', {blacklist}, {b})'
    , 'tenant 1: delete_blacklist_user');

select pg_temp.expect_ok('select * from auth.update_user_password(''t'', {target}, ''c'', {target}, ''own-hash'', null, null, {b})'
    , 'self: update_user_password');
select pg_temp.expect_ok('select * from auth.update_user_data(''t'', {target}, ''c'', {target}, ''Own'', _tenant_id := {b})'
    , 'self: update_user_data');
select pg_temp.expect_ok('select * from auth.create_user_identity_link(''t'', {target}, ''c'', {target}, ''email'', ''auditd04_own@example.com'', _tenant_id := {b})'
    , 'self: create_user_identity_link');

select pg_temp.expect_ok('select * from auth.delete_user_info(''t'', {sysadmin}, ''c'', {target}, {b})', 'tenant 1: delete_user_info');
select pg_temp.expect_count('select from auth.user_info where user_id = {target}', 0, 'target deleted by the tenant-1 admin');
