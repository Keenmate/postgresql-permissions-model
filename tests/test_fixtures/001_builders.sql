select pg_temp.expect_eq(
    (select string_agg(code, ',' order by code) from auth.tenant where tenant_id in (pg_temp.ctx_int('a'), pg_temp.ctx_int('b')))
    , 'fx_a,fx_b', 'new_tenant creates tenants fx_a and fx_b');

select pg_temp.expect_eq(
    (select string_agg(code, ',' order by code) from auth.user_group where tenant_id = pg_temp.ctx_int('a'))
    , 'fx_g,tenant_admins,tenant_members', 'tenant a has the default template groups and fx_g');

select pg_temp.expect_eq(
    (select jsonb_build_object('username', username, 'email', email, 'can_login', can_login)
     from auth.user_info where user_id = pg_temp.ctx_bigint('member'))
    , '{"username": "fx_member", "email": "fx_member@test.com", "can_login": true}'::jsonb
    , 'new_user creates fx_member that can log in');

select pg_temp.expect_true(
    auth.has_permission(pg_temp.ctx_bigint('admin'), 'fx', 'users.read_users', pg_temp.ctx_int('a'), false)
    , 'new_admin: admin reads users in a');

select pg_temp.expect_false(
    auth.has_permission(pg_temp.ctx_bigint('admin'), 'fx', 'users.read_users', pg_temp.ctx_int('b'), false)
    , 'new_admin: admin has nothing in b');

select pg_temp.expect_eq(
    (select code from auth.perm_set where perm_set_id = pg_temp.ctx_int('admin_ps'))
    , 'admin_ps', 'new_admin: perm set admin_ps in context');

select pg_temp.expect_true(
    auth.has_permission(pg_temp.ctx_bigint('member'), 'fx', 'users.read_users', pg_temp.ctx_int('a'), false)
    , 'grant_group + add_member: member reads users in a through g');

select pg_temp.expect_true(
    auth.has_permission(pg_temp.ctx_bigint('owner'), 'fx', 'groups.create_group', pg_temp.ctx_int('b'), false)
    , 'make_owner: owner holds tenant_owner in b');

select pg_temp.expect_true(
    auth.has_permission(pg_temp.ctx_bigint('direct'), 'fx', pg_temp.ctx_get('perm'), pg_temp.ctx_int('b'), false)
    , 'new_permission + grant_user: direct holds the new permission in b');

select pg_temp.expect_eq(
    (select jsonb_build_object('active', is_active, 'mapping', allows_group_mapping) from auth.provider where code = pg_temp.ctx_get('aad'))
    , '{"active": true, "mapping": true}'::jsonb, 'new_provider creates active fx_aad with group mapping');
