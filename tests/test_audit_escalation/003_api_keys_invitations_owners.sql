-- ============================================================================
-- API keys
-- ============================================================================
do $$
declare
    __k int;
begin
    select k.__api_key_id from auth.create_api_key('esc', 1, 'esc', 'ESC key', null, null, null, _tenant_id := pg_temp.ctx_int('esc')) k
    into __k;
    perform pg_temp.ctx_set('key', __k);
    perform auth.assign_api_key_permissions('esc', 1, 'esc', __k, 'elevated', null, pg_temp.ctx_int('esc'));
end $$;

select pg_temp.expect_raises('select * from auth.create_api_key(''esc'', {helper}, ''esc'', ''k1'', null, ''tenant_admin'', null, _tenant_id := {esc})'
    , '32010', 'helper creates a key with tenant_admin');
select pg_temp.expect_raises('select * from auth.create_api_key(''esc'', {helper}, ''esc'', ''k2'', null, null, array[''tenants.update_tenant''], _tenant_id := {esc})'
    , '32010', 'helper creates a key with a permission they lack');
select pg_temp.expect_raises('select * from auth.assign_api_key_permissions(''esc'', {helper}, ''esc'', {key}, null, array[''tenants.update_tenant''], {esc})'
    , '32010', 'helper gives a key a permission they lack');
select pg_temp.expect_raises('select * from auth.unassign_api_key_permissions(''esc'', {helper}, ''esc'', {key}, ''elevated'', null, {esc})'
    , '32010', 'helper takes a perm set they lack from a key');
select pg_temp.expect_ok('select * from auth.create_api_key(''esc'', {helper}, ''esc'', ''k3'', null, ''small'', array[''users.read_users''], _tenant_id := {esc})'
    , 'helper creates a key with a set they hold');
select pg_temp.expect_ok('select * from auth.assign_api_key_permissions(''esc'', {helper}, ''esc'', {key}, null, array[''users.read_users''], {esc})'
    , 'helper gives a key a permission they hold');

-- ============================================================================
-- Invitations: checked against the inviter when created
-- ============================================================================
select pg_temp.expect_raises('select * from auth.create_invitation(''esc'', {helper}, ''esc'', {esc}, ''new1@test.com'', ''[{"action_type_code": "assign_perm_set", "payload": {"perm_set_code": "tenant_admin"}}]'')'
    , '32010', 'helper invites with tenant_admin');
select pg_temp.expect_raises('select * from auth.create_invitation(''esc'', {helper}, ''esc'', {esc}, ''new2@test.com'', ''[{"action_type_code": "assign_permission", "payload": {"permission_code": "tenants.update_tenant"}}]'')'
    , '32010', 'helper invites with a permission they lack');
select pg_temp.expect_raises('select * from auth.create_invitation(''esc'', {helper}, ''esc'', {esc}, ''new3@test.com'', ''[{"action_type_code": "add_group_member", "payload": {"user_group_id": {g_admins}}}]'')'
    , '32010', 'helper invites into ESC Admins');
select pg_temp.expect_ok('select * from auth.create_invitation(''esc'', {helper}, ''esc'', {esc}, ''new4@test.com'', ''[{"action_type_code": "assign_perm_set", "payload": {"perm_set_code": "small"}}, {"action_type_code": "add_group_member", "payload": {"user_group_id": {g_small}}}]'')'
    , 'helper invites with what they hold');

select pg_temp.expect_eq(
    (select string_agg(i.target_email, ',' order by i.target_email) from auth.invitation i
     where i.tenant_id = pg_temp.ctx_int('esc'))
    , 'new4@test.com', 'only the allowed invitation exists');

-- ============================================================================
-- Owners: a tenant owner holds tenant_owner, a group owner adds members
-- ============================================================================
do $$
begin
    insert into auth.owner (created_by, tenant_id, user_id) values ('esc', pg_temp.ctx_int('esc'), pg_temp.ctx_bigint('target2'));
end $$;

select pg_temp.expect_raises('select * from auth.create_owner(''esc'', {helper}, ''esc'', {target}, null, {esc})'
    , '32010', 'helper makes someone tenant owner');
select pg_temp.expect_raises('select * from auth.create_owner(''esc'', {helper}, ''esc'', {helper}, null, {esc})'
    , '32010', 'helper makes themselves tenant owner');
select pg_temp.expect_raises('select auth.delete_owner(''esc'', {helper}, ''esc'', {target2}, null, {esc})'
    , '32010', 'helper removes a tenant owner');
select pg_temp.expect_raises('select * from auth.create_owner(''esc'', {helper}, ''esc'', {target}, {g_admins}, {esc})'
    , '32010', 'helper makes someone owner of ESC Admins');
select pg_temp.expect_ok('select * from auth.create_owner(''esc'', {helper}, ''esc'', {target}, {g_small}, {esc})'
    , 'helper makes someone owner of ESC Small');
select pg_temp.expect_ok('select * from auth.create_owner(''esc'', {owner}, ''esc'', {target}, null, {esc})'
    , 'the tenant owner appoints another tenant owner');

select pg_temp.expect_eq(
    (select string_agg(ui.username, ',' order by ui.username)
     from auth.owner o inner join auth.user_info ui on ui.user_id = o.user_id
     where o.tenant_id = pg_temp.ctx_int('esc') and o.user_group_id is null)
    , 'esc_owner,esc_target,esc_target2', 'tenant owners');
