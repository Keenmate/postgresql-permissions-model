-- ============================================================================
-- Only tenant owners make or unmake tenant admins
-- ============================================================================
select pg_temp.expect_raises('select * from auth.assign_permission(''ah'', {admin}, ''ah'', null, {user}, ''tenant_admin'', null, {abc})'
    , '32001', 'a plain tenant admin can''t assign perm sets at all');
select pg_temp.expect_raises('select * from auth.assign_permission(''ah'', {padmin}, ''ah'', null, {user}, ''tenant_admin'', null, {abc})'
    , '32010', 'the admin assigns tenant_admin to a user');
select pg_temp.expect_raises('select * from auth.create_user_group_member(''ah'', {admin}, ''ah'', {g_admins}, {user}, {abc})'
    , '32010', 'the admin adds a user to Tenant Admins');
select pg_temp.expect_raises('select * from auth.create_user_group_rule_mapping(''ah'', {admin}, ''ah'', {g_admins}, _rule := ''{"mode": "always"}'', _tenant_id := {abc})'
    , '32010', 'the admin maps an Azure group to Tenant Admins');
select pg_temp.expect_raises('select * from auth.assign_permission(''ah'', {padmin}, ''ah'', {g_members}, null, ''tenant_admin'', null, {abc})'
    , '32010', 'the admin assigns tenant_admin to another group');
select pg_temp.expect_raises('select * from auth.create_perm_set_permissions(''ah'', {padmin}, ''ah'', {ps_admin}, array[''tenants.get_users''], {abc})'
    , '32010', 'the admin adds a permission to the tenant_admin set');
select pg_temp.expect_raises('select * from auth.update_perm_set(''ah'', {padmin}, ''ah'', {ps_admin}, ''Admins'', true, {abc})'
    , '32010', 'the admin renames the tenant_admin set');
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
    , '32010', 'the admin removes another admin''s tenant_admin');
select pg_temp.expect_raises('select auth.delete_user_group_member(''ah'', {admin}, ''ah'', {g_admins}, {user2}, {abc})'
    , '32010', 'the admin removes user2 from Tenant Admins');

-- ============================================================================
-- Tenant admins manage the tenant's groups (and its rules, not global ones)
-- ============================================================================
do $$
declare
    __admin bigint := pg_temp.ctx_bigint('admin');
    __abc   int := pg_temp.ctx_int('abc');
    __g     int;
begin
    select g.__user_group_id from auth.create_user_group('ah', __admin, 'ah', 'AH Team', _tenant_id := __abc) g into __g;
    perform pg_temp.ctx_set('g_team', __g);
    perform auth.create_user_group_member('ah', __admin, 'ah', __g, pg_temp.ctx_bigint('user'), __abc);
    perform auth.create_user_group_rule_mapping('ah', __admin, 'ah', __g
        , _rule := '{"mode": "conditional", "conditions": [{"field": "email_domain", "op": "is", "values": ["abc.com"]}]}', _tenant_id := __abc);
    perform auth.create_user_group_member('ah', __admin, 'ah', pg_temp.ctx_int('g_members'), pg_temp.ctx_bigint('user'), __abc);
end $$;

select pg_temp.expect_eq(
    (select count(*) from auth.user_group_member m where m.user_group_id = pg_temp.ctx_int('g_team'))
        || ':' || (select count(*) from auth.user_group_mapping m where m.user_group_id = pg_temp.ctx_int('g_team'))
    , '1:1', 'the admin built a group with a member and a rule mapping');

do $$
begin
    perform auth.update_user_group('ah', pg_temp.ctx_bigint('admin'), 'ah', pg_temp.ctx_int('g_team'), 'AH Team 2', true, true, false, pg_temp.ctx_int('abc'));
    perform auth.delete_user_group('ah', pg_temp.ctx_bigint('admin'), 'ah', pg_temp.ctx_int('g_team'), pg_temp.ctx_int('abc'));
end $$;

select pg_temp.expect_eq((select count(*) from auth.user_group where user_group_id = pg_temp.ctx_int('g_team')), 0::bigint, 'and deleted it');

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
select pg_temp.expect_eq((select string_agg(distinct ps.is_owner_only::text, ',') from auth.perm_set ps where ps.code = 'tenant_admin'), 'true'
    , 'the tenant_admin copies are owner-only, tenant 1''s too');
