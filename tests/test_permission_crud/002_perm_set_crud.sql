-- ============================================================================
-- auth.create_perm_set: tenant A's admin creates a perm set in A
-- ============================================================================
do $$
declare
    __r record;
begin
    select ps.__perm_set_id, ps.__code
    from auth.create_perm_set('perm_crud_test', pg_temp.ctx_bigint('admin'), 'pc-corr-4', 'PC Test Perm Set',
        false, true, array[pg_temp.ctx_get('ps_perm')], pg_temp.ctx_int('a')) ps
    into __r;

    perform pg_temp.ctx_set('perm_set_id', __r.__perm_set_id);
    perform pg_temp.ctx_set('perm_set_code', __r.__code);
end $$;

select pg_temp.expect_eq(
    (select format('%s|%s|%s|%s', ps.code, ps.tenant_id = pg_temp.ctx_int('a'), ps.is_system, ps.is_assignable)
     from auth.perm_set ps
     where ps.perm_set_id = pg_temp.ctx_int('perm_set_id'))
    , 'pc_test_perm_set|t|f|t', 'perm set created in tenant A');

select pg_temp.expect_eq(
    (select string_agg(p.full_code::text, ',' order by p.full_code)
     from auth.perm_set_perm psp
              inner join auth.permission p on p.permission_id = psp.permission_id
     where psp.perm_set_id = pg_temp.ctx_int('perm_set_id'))
    , 'fx_ps_perm', 'perm set holds the given permission');

select pg_temp.expect_raises('select * from auth.create_perm_set(''perm_crud_test'', {nobody}, ''pc-corr-4'', ''PC Denied Set'', false, true, null, {a})'
    , '32001', 'user without permissions cannot create a perm set');

select pg_temp.expect_raises('select * from auth.create_perm_set(''perm_crud_test'', {admin_b}, ''pc-corr-4'', ''PC Denied Set'', false, true, null, {a})'
    , '32001', 'tenant-B admin cannot create a perm set in tenant A');

select pg_temp.expect_count('select from auth.perm_set where code = ''pc_denied_set'''
    , 0, 'denied calls created no perm set');

-- ============================================================================
-- auth.update_perm_set: tenant A's admin renames upd_set
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('upd_result'
        , (select ps.__perm_set_id
           from auth.update_perm_set('perm_crud_test', pg_temp.ctx_bigint('admin'), 'pc-corr-5', pg_temp.ctx_int('upd_set')
               , 'PC Test Perm Set Updated', true, pg_temp.ctx_int('a')) ps));
end $$;

select pg_temp.expect_eq(pg_temp.ctx_int('upd_result'), pg_temp.ctx_int('upd_set'), 'update_perm_set returns the updated perm set');

select pg_temp.expect_eq(
    (select t.value
     from public.translation t
     where t.data_group = 'perm_set' and t.data_object_code = 'upd_set' and t.context = 'title' and t.language_code = 'en')
    , 'PC Test Perm Set Updated', 'perm set title updated');

select pg_temp.expect_raises('select * from auth.update_perm_set(''perm_crud_test'', {admin_b}, ''pc-corr-6'', {upd_set}, ''PC Hijacked'', true, {b})'
    , '32006', 'tenant-B admin cannot update tenant A''s perm set through tenant B');

select pg_temp.expect_raises('select * from auth.update_perm_set(''perm_crud_test'', {nobody}, ''pc-corr-6'', {upd_set}, ''PC Hijacked'', true, {a})'
    , '32001', 'user without permissions cannot update a perm set');

select pg_temp.expect_eq(
    (select format('%s|%s', t.value, ps.is_assignable)
     from auth.perm_set ps
              inner join public.translation t
                         on t.data_group = 'perm_set' and t.data_object_code = ps.code and t.context = 'title' and t.language_code = 'en'
     where ps.perm_set_id = pg_temp.ctx_int('upd_set'))
    , 'PC Test Perm Set Updated|t', 'denied updates changed nothing');
