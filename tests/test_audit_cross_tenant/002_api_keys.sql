-- ============================================================================
-- API keys: admin_b calls with A's key id and _tenant_id = B.
-- Every call raises 30007 (API key not found) and A's key is unchanged.
-- ============================================================================
select pg_temp.expect_raises('select * from auth.assign_api_key_permissions(''t'', {admin_b_id}, ''c'', {key_a_id}, ''a02_admin'', null, {b_id})'
    , '30007', 'assign_api_key_permissions');
select pg_temp.expect_raises('select * from auth.unassign_api_key_permissions(''t'', {admin_b_id}, ''c'', {key_a_id}, ''a02_admin'', null, {b_id})'
    , '30007', 'unassign_api_key_permissions');
select pg_temp.expect_raises('select * from auth.update_api_key(''t'', {admin_b_id}, ''c'', {key_a_id}, ''hijacked'', null, null, null, {b_id})'
    , '30007', 'update_api_key');
select pg_temp.expect_raises('select * from auth.update_api_key_secret(''t'', {admin_b_id}, ''c'', {key_a_id}, ''a02-new-secret'', {b_id})'
    , '30007', 'update_api_key_secret');
select pg_temp.expect_raises('select * from auth.delete_api_key(''t'', {admin_b_id}, ''c'', {key_a_id}, {b_id})'
    , '30007', 'delete_api_key');

select pg_temp.expect_count('select from auth.api_key where api_key_id = {key_a_id}', 1, 'A''s API key still exists');
select pg_temp.expect_eq((select title from auth.api_key where api_key_id = pg_temp.ctx_int('key_a_id')), 'A02 key A'
    , 'A''s API key title is unchanged');
select pg_temp.expect_false(
    (select secret_hash = auth.generate_api_secret_hash('a02-new-secret') from auth.api_key where api_key_id = pg_temp.ctx_int('key_a_id'))
    , 'A''s API key secret is unchanged');
select pg_temp.expect_count(
    'select from auth.permission_assignment
     where user_id = (select ui.user_id
                      from auth.api_key ak
                               inner join auth.user_info ui on ui.code = auth.generate_api_key_username(ak.api_key)
                      where ak.api_key_id = {key_a_id})'
    , 0, 'A''s API key user has no permission assignment');

-- ============================================================================
-- Own tenant still works: admin_b updates and rotates B's key
-- ============================================================================
select pg_temp.expect_eq(
    (select k.__title
     from auth.update_api_key('t', pg_temp.ctx_bigint('admin_b_id'), 'c', pg_temp.ctx_int('key_b_id'), 'A02 key B renamed', null, null, null, pg_temp.ctx_int('b_id')) k)
    , 'A02 key B renamed', 'own tenant: update_api_key');

do $$
declare
    __secret text;
begin
    select k.__api_secret
    from auth.update_api_key_secret('t', pg_temp.ctx_bigint('admin_b_id'), 'c', pg_temp.ctx_int('key_b_id'), 'a02-own-secret', pg_temp.ctx_int('b_id')) k
    into __secret;

    perform pg_temp.expect_eq(
        jsonb_build_object('returned', __secret
            , 'stored', (select secret_hash = auth.generate_api_secret_hash('a02-own-secret') from auth.api_key where api_key_id = pg_temp.ctx_int('key_b_id')))
        , '{"returned": "a02-own-secret", "stored": true}'::jsonb, 'own tenant: update_api_key_secret stored the new secret');
end $$;
