-- ============================================================================
-- auth.create_owner: tenant A's owner_admin makes user an owner of group owned
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('owner_id'
        , (select co.__owner_id
           from auth.create_owner('test', pg_temp.ctx_bigint('owner_admin'), null, pg_temp.ctx_bigint('user')
               , pg_temp.ctx_int('owned'), pg_temp.ctx_int('a')) co));
end $$;

select pg_temp.expect_eq(
    (select format('%s|%s|%s', o.user_id = pg_temp.ctx_bigint('user'), o.user_group_id = pg_temp.ctx_int('owned')
               , o.tenant_id = pg_temp.ctx_int('a'))
     from auth.owner o
     where o.owner_id = pg_temp.ctx_bigint('owner_id'))
    , 't|t|t', 'create_owner stored the group owner in tenant A');

-- ============================================================================
-- create_owner / delete_owner denials
-- ============================================================================
select pg_temp.expect_raises('select * from auth.create_owner(''test'', {nobody}, null, {nobody}, {owned}, {a})'
    , '32001', 'User without permission cannot create a group owner');

select pg_temp.expect_raises('select * from auth.create_owner(''test'', {owner_admin_b}, null, {owner_admin_b}, {owned}, {a})'
    , '32001', 'Tenant-B admin cannot create a group owner in tenant A');

select pg_temp.expect_raises('select * from auth.create_owner(''test'', {owner_admin_b}, null, {owner_admin_b}, {owned}, {b})'
    , '33011', 'Tenant-B admin cannot own tenant A''s group through tenant B');

select pg_temp.expect_raises('select auth.delete_owner(''test'', {nobody}, null, {old_owner}, {owned}, {a})'
    , '32001', 'User without permission cannot delete a group owner');

select pg_temp.expect_raises('select auth.delete_owner(''test'', {owner_admin_b}, null, {old_owner}, {owned}, {b})'
    , '33011', 'Tenant-B admin cannot remove tenant A''s group owner through tenant B');

select pg_temp.expect_count('select from auth.owner where user_id in ({nobody}, {owner_admin_b})'
    , 0, 'Denied creates added no owner');

select pg_temp.expect_count('select from auth.owner where user_id = {old_owner} and user_group_id = {owned} and tenant_id = {a}'
    , 1, 'Denied deletes left old_owner in place');

-- ============================================================================
-- auth.delete_owner: owner_admin removes the owner made in setup
-- ============================================================================
select pg_temp.expect_ok('select auth.delete_owner(''test'', {owner_admin}, null, {old_owner}, {owned}, {a})'
    , 'delete_owner runs for tenant A''s owner_admin');

select pg_temp.expect_count('select from auth.owner where user_id = {old_owner}'
    , 0, 'delete_owner removed the owner row');
