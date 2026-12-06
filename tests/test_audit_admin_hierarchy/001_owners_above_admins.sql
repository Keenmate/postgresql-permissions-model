-- ============================================================================
-- Only tenant owners make or unmake tenant admins
-- ah_admin holds tenant_admin only (no permissions.* rights); ah_padmin holds
-- tenant_admin plus permissions.assign/unassign/update, so it gets past the
-- permission check and meets the owner-only rule
-- ============================================================================
select pg_temp.expect_raises('select * from auth.assign_permission(''ah'', {admin}, ''ah'', null, {user}, ''tenant_admin'', null, {abc})'
    , '32001', 'a plain tenant admin can''t assign perm sets at all');
select pg_temp.expect_raises('select * from auth.assign_permission(''ah'', {padmin}, ''ah'', null, {user}, ''tenant_admin'', null, {abc})'
    , '32010', 'the permission admin assigns tenant_admin to a user');
select pg_temp.expect_raises('select * from auth.create_user_group_member(''ah'', {admin}, ''ah'', {g_admins}, {user}, {abc})'
    , '32010', 'the admin adds a user to Tenant Admins');
select pg_temp.expect_raises('select * from auth.create_user_group_mapping(''ah'', {admin}, ''ah'', {g_admins}, ''{aad}'', ''azure-admins'', ''Azure admins'', _tenant_id := {abc})'
    , '32010', 'the admin maps an Azure group to Tenant Admins');
select pg_temp.expect_raises('select * from auth.create_user_group_rule_mapping(''ah'', {admin}, ''ah'', {g_admins}, _rule := ''{"mode": "always"}'', _tenant_id := {abc})'
    , '32010', 'the admin maps a rule to Tenant Admins');
select pg_temp.expect_count('select 1 from auth.user_group_mapping where user_group_id = {g_admins}'
    , 0, 'Tenant Admins has no mappings');
select pg_temp.expect_raises('select * from auth.assign_permission(''ah'', {padmin}, ''ah'', {g_members}, null, ''tenant_admin'', null, {abc})'
    , '32010', 'the permission admin assigns tenant_admin to another group');
select pg_temp.expect_raises('select * from auth.create_perm_set_permissions(''ah'', {padmin}, ''ah'', {ps_admin}, array[''tenants.get_users''], {abc})'
    , '32010', 'the permission admin adds a permission to the tenant_admin set');
select pg_temp.expect_raises('select * from auth.update_perm_set(''ah'', {padmin}, ''ah'', {ps_admin}, ''Admins'', true, {abc})'
    , '32010', 'the permission admin renames the tenant_admin set');
select pg_temp.expect_raises('select * from auth.create_owner(''ah'', {admin}, ''ah'', {user}, null, {abc})'
    , '32001', 'the admin makes someone an owner');

-- owners do
do $$
begin
    perform auth.assign_permission('ah', pg_temp.ctx_bigint('owner'), 'ah', null, pg_temp.ctx_bigint('user'), 'tenant_admin', null, pg_temp.ctx_int('abc'));
end $$;

select pg_temp.expect_eq(auth.has_permission(pg_temp.ctx_bigint('user'), 'ah', 'tenants.update_tenant', pg_temp.ctx_int('abc'), _throw_err := false)
    , true, 'the owner made the user an admin');

do $$
begin
    perform auth.create_user_group_member('ah', pg_temp.ctx_bigint('owner'), 'ah', pg_temp.ctx_int('g_admins'), pg_temp.ctx_bigint('user2'), pg_temp.ctx_int('abc'));
end $$;

select pg_temp.expect_eq(auth.has_permission(pg_temp.ctx_bigint('user2'), 'ah', 'tenants.update_tenant', pg_temp.ctx_int('abc'), _throw_err := false)
    , true, 'the owner added user2 to Tenant Admins');

select pg_temp.expect_raises('select * from auth.unassign_permission(''ah'', {padmin}, ''ah'', (select assignment_id from auth.permission_assignment where user_id = {user} and tenant_id = {abc}), {abc})'
    , '32010', 'the permission admin removes another admin''s tenant_admin');
select pg_temp.expect_raises('select auth.delete_user_group_member(''ah'', {admin}, ''ah'', {g_admins}, {user2}, {abc})'
    , '32010', 'the admin removes user2 from Tenant Admins');

-- ============================================================================
-- Tenant admins manage the tenant's groups (and its rules, not global ones)
-- ============================================================================
do $$
declare
    __g int;
begin
    select g.__user_group_id
    from auth.create_user_group('ah', pg_temp.ctx_bigint('admin'), 'ah', 'AH Team', _tenant_id := pg_temp.ctx_int('abc')) g
    into __g;
    perform pg_temp.ctx_set('g_team', __g);
end $$;

select pg_temp.expect_eq((select tenant_id from auth.user_group where user_group_id = pg_temp.ctx_int('g_team'))
    , pg_temp.ctx_int('abc'), 'the admin created AH Team in ABC');

select pg_temp.expect_ok('select * from auth.create_user_group_member(''ah'', {admin}, ''ah'', {g_team}, {user}, {abc})'
    , 'the admin adds the user to AH Team');

select pg_temp.expect_ok('select * from auth.create_user_group_rule_mapping(''ah'', {admin}, ''ah'', {g_team}
        , _rule := ''{"mode": "conditional", "conditions": [{"field": "email_domain", "op": "is", "values": ["abc.com"]}]}'', _tenant_id := {abc})'
    , 'the admin maps a tenant rule to AH Team');

select pg_temp.expect_eq(
    (select count(*) from auth.user_group_member m where m.user_group_id = pg_temp.ctx_int('g_team') and m.user_id = pg_temp.ctx_bigint('user'))
        || ':' || (select count(*) from auth.user_group_mapping m where m.user_group_id = pg_temp.ctx_int('g_team'))
    , '1:1', 'AH Team has the member and the rule mapping');

select pg_temp.expect_ok('select * from auth.create_user_group_member(''ah'', {admin}, ''ah'', {g_members}, {user}, {abc})'
    , 'the admin adds the user to Tenant Members');

select pg_temp.expect_count('select 1 from auth.user_group_member where user_group_id = {g_members} and user_id = {user} and member_type_code = ''manual'''
    , 1, 'the user is a manual member of Tenant Members');

select pg_temp.expect_ok('select * from auth.update_user_group(''ah'', {admin}, ''ah'', {g_team}, ''AH Team 2'', true, true, false, {abc})'
    , 'the admin updates AH Team');

select pg_temp.expect_eq((select title from auth.user_group where user_group_id = pg_temp.ctx_int('g_team'))
    , 'AH Team 2', 'AH Team was renamed');

select pg_temp.expect_ok('select * from auth.delete_user_group(''ah'', {admin}, ''ah'', {g_team}, {abc})'
    , 'the admin deletes AH Team');

select pg_temp.expect_eq((select count(*) from auth.user_group where user_group_id = pg_temp.ctx_int('g_team')), 0::bigint, 'AH Team is gone');

select pg_temp.expect_raises('select * from auth.create_user_group_member(''ah'', {admin}, ''ah'', {g_readers}, {user}, {abc})'
    , '32010', 'the admin adds a member to a group whose rights they lack (D-19)');
select pg_temp.expect_raises('select * from auth.create_rule(''ah'', {admin}, ''ah'', ''X'', ''{"mode": "always"}'', _is_global := true, _tenant_id := {abc})'
    , '32001', 'the admin creates a global rule');

-- ============================================================================
-- Tenant 1 is not affected
-- ============================================================================
do $$
declare
    __full bigint := pg_temp.ctx_bigint('full');
begin
    perform auth.create_tenant_template_group('ah', __full, 'ah'
        , (select t.__tenant_template_id from auth.get_tenant_templates(__full, 'ah') t where t.__is_default)
        , 'AH Extra Admins', array['tenant_admin']);
end $$;

select pg_temp.expect_eq((select count(*) from auth.tenant_template_group where title = 'AH Extra Admins'), 1::bigint
    , 'full_admin puts tenant_admin into a template');
select pg_temp.expect_eq(
    (select string_agg(ps.tenant_id::text || '=' || ps.is_owner_only::text, ',' order by ps.tenant_id)
     from auth.perm_set ps
     where ps.code = 'tenant_admin' and ps.tenant_id in (1, pg_temp.ctx_int('abc')))
    , '1=true,' || pg_temp.ctx_get('abc') || '=true'
    , 'the tenant_admin sets are owner-only, in ABC and tenant 1');
