-- ============================================================================
-- Assigning and unassigning permissions and perm sets: only what you hold
-- ============================================================================
do $$
declare
    __a bigint;
begin
    -- given by the system, for the unassign checks
    select a.assignment_id from unsecure.assign_permission('esc', 1, 'esc', null, pg_temp.ctx_bigint('target2')
        , 'tenant_admin', _tenant_id := pg_temp.ctx_int('esc')) a into __a;
    perform pg_temp.ctx_set('a_admin', __a);
    select a.assignment_id from unsecure.assign_permission('esc', 1, 'esc', null, pg_temp.ctx_bigint('target2')
        , 'small', _tenant_id := pg_temp.ctx_int('esc')) a into __a;
    perform pg_temp.ctx_set('a_small', __a);
end $$;

select pg_temp.expect_raises('select * from auth.assign_permission(''esc'', {helper}, ''esc'', null, {target}, ''tenant_admin'', null, {esc})'
    , '32010', 'helper assigns the tenant_admin perm set to a user');
select pg_temp.expect_raises('select * from auth.assign_permission(''esc'', {helper}, ''esc'', null, {target}, ''elevated'', null, {esc})'
    , '32010', 'helper assigns a perm set with a permission they lack');
select pg_temp.expect_raises('select * from auth.assign_permission(''esc'', {helper}, ''esc'', null, {target}, null, ''tenants.update_tenant'', {esc})'
    , '32010', 'helper assigns a permission they lack');
select pg_temp.expect_raises('select * from auth.assign_permission(''esc'', {helper}, ''esc'', null, {target}, null, ''users'', {esc})'
    , '32010', 'helper assigns an ancestor of a permission they hold');
select pg_temp.expect_raises('select * from auth.assign_permission(''esc'', {helper}, ''esc'', {g_small}, null, ''tenant_admin'', null, {esc})'
    , '32010', 'helper assigns tenant_admin to a group');
select pg_temp.expect_raises('select * from auth.assign_permission(''esc'', {helper}, ''esc'', null, {helper}, ''tenant_owner'', null, {esc})'
    , '32010', 'helper gives themselves tenant_owner');

select pg_temp.expect_ok('select * from auth.assign_permission(''esc'', {helper}, ''esc'', null, {target}, ''small'', null, {esc})'
    , 'helper assigns a perm set they hold');
select pg_temp.expect_ok('select * from auth.assign_permission(''esc'', {helper}, ''esc'', null, {target}, null, ''users.read_users'', {esc})'
    , 'helper assigns a permission they hold');
select pg_temp.expect_ok('select * from auth.assign_permission(''esc'', {helper}, ''esc'', null, {target}, null, ''journal.read_journal'', {esc})'
    , 'helper assigns a descendant of a node they hold (journal)');
select pg_temp.expect_ok('select * from auth.assign_permission(''esc'', {helper}, ''esc'', {g_small}, null, ''helpdesk'', null, {esc})'
    , 'helper assigns their own Helpdesk set');

select pg_temp.expect_raises('select * from auth.unassign_permission(''esc'', {helper}, ''esc'', {a_admin}, {esc})'
    , '32010', 'helper unassigns tenant_admin');
select pg_temp.expect_ok('select * from auth.unassign_permission(''esc'', {helper}, ''esc'', {a_small}, {esc})'
    , 'helper unassigns a set they hold');

select pg_temp.expect_eq(
    (select string_agg(coalesce(ps.code, p.full_code::text), ',' order by coalesce(ps.code, p.full_code::text))
     from auth.permission_assignment pa
              left join auth.perm_set ps on ps.perm_set_id = pa.perm_set_id
              left join auth.permission p on p.permission_id = pa.permission_id
     where pa.user_id = pg_temp.ctx_bigint('target'))
    , 'journal.read_journal,small,users.read_users', 'target got nothing of tenant_admin');
select pg_temp.expect_eq(
    (select string_agg(ps.code, ',' order by ps.code)
     from auth.permission_assignment pa
              inner join auth.perm_set ps on ps.perm_set_id = pa.perm_set_id
     where pa.user_id = pg_temp.ctx_bigint('target2'))
    , 'tenant_admin', 'target2 still has tenant_admin, not small');

-- ============================================================================
-- Exemptions: tenant owners and user 1
-- ============================================================================
select pg_temp.expect_ok('select * from auth.assign_permission(''esc'', {owner}, ''esc'', null, {target}, ''tenant_admin'', null, {esc})'
    , 'the tenant owner assigns tenant_admin');
select pg_temp.expect_ok('select * from auth.assign_permission(''esc'', 1, ''esc'', null, {target}, ''elevated'', null, {esc})'
    , 'user 1 assigns elevated');
