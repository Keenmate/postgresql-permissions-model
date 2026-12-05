-- ============================================================================
-- Perm set edits: add or remove only what you hold
-- ============================================================================
select pg_temp.expect_raises('select * from auth.create_perm_set(''esc'', {helper}, ''esc'', ''Sneaky'', _permissions := array[''tenants.update_tenant''], _tenant_id := {esc})'
    , '32010', 'helper creates a perm set with a permission they lack');
select pg_temp.expect_raises('select * from auth.create_perm_set_permissions(''esc'', {helper}, ''esc'', {ps_small}, array[''tenants.update_tenant''], {esc})'
    , '32010', 'helper adds a permission they lack to a set');
select pg_temp.expect_raises('select * from auth.delete_perm_set_permissions(''esc'', {helper}, ''esc'', {ps_elevated}, array[''tenants.update_tenant''], {esc})'
    , '32010', 'helper removes a permission they lack from a set');
select pg_temp.expect_raises('select * from auth.update_perm_set(''esc'', {helper}, ''esc'', {ps_elevated}, ''Elevated'', false, {esc})'
    , '32010', 'helper switches assignability of a set they don''t hold');
select pg_temp.expect_raises('select * from auth.ensure_perm_sets(''esc'', {helper}, ''esc'', ''[{"title": "Small", "permissions": ["users.read_users", "tenants.update_tenant"]}]'', _tenant_id := {esc})'
    , '32010', 'ensure_perm_sets adds a permission the caller lacks');

select pg_temp.expect_ok('select * from auth.create_perm_set(''esc'', {helper}, ''esc'', ''Readers'', _permissions := array[''users.read_users''], _tenant_id := {esc})'
    , 'helper creates a perm set with a permission they hold');
select pg_temp.expect_ok('select * from auth.create_perm_set_permissions(''esc'', {helper}, ''esc'', {ps_elevated}, array[''journal.read_journal''], {esc})'
    , 'helper adds a permission they hold to a set');
select pg_temp.expect_ok('select * from auth.update_perm_set(''esc'', {helper}, ''esc'', {ps_elevated}, ''Elevated renamed'', true, {esc})'
    , 'helper renames a set without changing its assignability');

select pg_temp.expect_eq(
    (select string_agg(p.full_code::text, ',' order by p.full_code::text)
     from auth.perm_set_perm psp inner join auth.permission p on p.permission_id = psp.permission_id
     where psp.perm_set_id = pg_temp.ctx_int('ps_elevated'))
    , 'journal.read_journal,tenants.update_tenant', 'Elevated still holds only what was allowed');
select pg_temp.expect_eq(
    (select string_agg(p.full_code::text, ',' order by p.full_code::text)
     from auth.perm_set_perm psp inner join auth.permission p on p.permission_id = psp.permission_id
     where psp.perm_set_id = pg_temp.ctx_int('ps_small'))
    , 'users.read_users', 'Small got nothing new');

-- ============================================================================
-- Group members: you must hold the group's permissions; group owners may add anyway
-- ============================================================================
do $$
begin
    perform unsecure.create_user_group_member('esc', 1, 'esc', pg_temp.ctx_int('g_admins'), pg_temp.ctx_bigint('target2')
        , pg_temp.ctx_int('esc'));
end $$;

select pg_temp.expect_raises('select * from auth.create_user_group_member(''esc'', {helper}, ''esc'', {g_admins}, {target}, {esc})'
    , '32010', 'helper adds a member to ESC Admins');
select pg_temp.expect_raises('select * from auth.create_user_group_member(''esc'', {helper}, ''esc'', {g_admins}, {helper}, {esc})'
    , '32010', 'helper adds themselves to ESC Admins');
select pg_temp.expect_raises('select auth.delete_user_group_member(''esc'', {helper}, ''esc'', {g_admins}, {target2}, {esc})'
    , '32010', 'helper removes a member from ESC Admins');
select pg_temp.expect_ok('select * from auth.create_user_group_member(''esc'', {helper}, ''esc'', {g_small}, {target}, {esc})'
    , 'helper adds a member to ESC Small');
select pg_temp.expect_ok('select * from auth.create_user_group_member(''esc'', {gowner}, ''esc'', {g_admins}, {target}, {esc})'
    , 'the group owner adds a member to ESC Admins');
select pg_temp.expect_ok('select auth.delete_user_group_member(''esc'', {gowner}, ''esc'', {g_admins}, {target}, {esc})'
    , 'the group owner removes a member from ESC Admins');

-- ============================================================================
-- Group mappings and rule mappings
-- ============================================================================
do $$
declare
    __m int;
begin
    insert into auth.user_group_mapping (created_by, user_group_id, provider_code, mapped_object_id)
    values ('esc', pg_temp.ctx_int('g_admins'), 'esc_aad', 'admins')
    returning user_group_mapping_id into __m;
    perform pg_temp.ctx_set('m_admins', __m);
end $$;

select pg_temp.expect_raises('select * from auth.create_user_group_mapping(''esc'', {helper}, ''esc'', {g_admins}, ''esc_aad'', ''everyone'', _tenant_id := {esc})'
    , '32010', 'helper maps an Azure group to ESC Admins');
select pg_temp.expect_raises('select * from auth.create_user_group_rule_mapping(''esc'', {helper}, ''esc'', {g_admins}, _rule := ''{"mode": "always"}'', _tenant_id := {esc})'
    , '32010', 'helper puts a rule mapping on ESC Admins');
select pg_temp.expect_raises('select * from auth.ensure_user_group_mappings(''esc'', {helper}, ''esc'', jsonb_build_array(jsonb_build_object(''user_group_id'', {g_admins}, ''provider_code'', ''esc_aad'', ''mapped_object_id'', ''everyone'')), {esc})'
    , '32010', 'ensure_user_group_mappings on ESC Admins');
select pg_temp.expect_raises('select auth.delete_user_group_mapping(''esc'', {helper}, ''esc'', {m_admins}, {esc})'
    , '32010', 'helper deletes the mapping of ESC Admins');
select pg_temp.expect_ok('select * from auth.create_user_group_mapping(''esc'', {helper}, ''esc'', {g_small}, ''esc_aad'', ''readers'', _tenant_id := {esc})'
    , 'helper maps an Azure group to ESC Small');
select pg_temp.expect_ok('select * from auth.create_user_group_rule_mapping(''esc'', {helper}, ''esc'', {g_small}, _rule := ''{"mode": "always"}'', _tenant_id := {esc})'
    , 'helper puts a rule mapping on ESC Small');

-- ============================================================================
-- Editing a shared rule: you must hold the permissions of every group using it
-- ============================================================================
do $$
declare
    __r int;
begin
    insert into auth.rule (created_by, updated_by, tenant_id, code, title, rule)
    values ('esc', 'esc', pg_temp.ctx_int('esc'), 'esc_admins_rule', 'ESC admins rule', '{"mode": "never"}')
    returning rule_id into __r;
    perform pg_temp.ctx_set('rule_admins', __r);
    insert into auth.user_group_mapping (created_by, user_group_id, rule_id) values ('esc', pg_temp.ctx_int('g_admins'), __r);

    insert into auth.rule (created_by, updated_by, tenant_id, code, title, rule)
    values ('esc', 'esc', pg_temp.ctx_int('esc'), 'esc_small_rule', 'ESC small rule', '{"mode": "never"}')
    returning rule_id into __r;
    perform pg_temp.ctx_set('rule_small', __r);
    insert into auth.user_group_mapping (created_by, user_group_id, rule_id) values ('esc', pg_temp.ctx_int('g_small'), __r);
end $$;

select pg_temp.expect_raises('select * from auth.update_rule(''esc'', {helper}, ''esc'', {rule_admins}, ''x'', ''{"mode": "always"}'', _tenant_id := {esc})'
    , '32010', 'helper opens the rule ESC Admins uses to everyone');
select pg_temp.expect_ok('select * from auth.update_rule(''esc'', {helper}, ''esc'', {rule_small}, ''x'', ''{"mode": "always"}'', _tenant_id := {esc})'
    , 'helper edits the rule ESC Small uses');

select pg_temp.expect_eq(
    (select rule ->> 'mode' from auth.rule where rule_id = pg_temp.ctx_int('rule_admins'))
    , 'never', 'the admins rule is unchanged');
select pg_temp.expect_eq(
    (select string_agg(ui.username, ',' order by ui.username)
     from auth.user_group_member m inner join auth.user_info ui on ui.user_id = m.user_id
     where m.user_group_id = pg_temp.ctx_int('g_admins'))
    , 'esc_target2', 'nobody new in ESC Admins');
