-- ============================================================================
-- unsecure.copy_perm_set with NULL _new_title (bug regression)
--   copies tenant A's copy_src to tenant B; the title (and code) come from the source.
--   unsecure has no permission check; _user_id only goes to the journal.
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('copy_null_id'
        , (select ps.perm_set_id
           from unsecure.copy_perm_set('perm_crud_test', pg_temp.ctx_bigint('admin'), 'pc-corr-14', 'copy_src'
               , pg_temp.ctx_int('a'), pg_temp.ctx_int('b'), null) ps));
end $$;

select pg_temp.expect_eq(
    (select format('%s|%s', ps.code, ps.tenant_id = pg_temp.ctx_int('b'))
     from auth.perm_set ps
     where ps.perm_set_id = pg_temp.ctx_int('copy_null_id'))
    , 'copy_src|t', 'copy_perm_set with NULL title copies to tenant B under the source code');

-- ============================================================================
-- unsecure.copy_perm_set with provided _new_title (within tenant A)
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('copy_custom_id'
        , (select ps.perm_set_id
           from unsecure.copy_perm_set('perm_crud_test', pg_temp.ctx_bigint('admin'), 'pc-corr-15', 'copy_src'
               , pg_temp.ctx_int('a'), pg_temp.ctx_int('a'), 'PC Copied Perm Set Custom') ps));
end $$;

select pg_temp.expect_eq(
    (select format('%s|%s', ps.code, ps.tenant_id = pg_temp.ctx_int('a'))
     from auth.perm_set ps
     where ps.perm_set_id = pg_temp.ctx_int('copy_custom_id'))
    , 'pc_copied_perm_set_custom|t', 'copy_perm_set with custom title');

-- ============================================================================
-- copies carry exactly the source's permissions
-- ============================================================================
select pg_temp.expect_eq(
    (select string_agg(p.full_code::text, ',' order by p.full_code)
     from auth.perm_set_perm psp
              inner join auth.permission p on p.permission_id = psp.permission_id
     where psp.perm_set_id = pg_temp.ctx_int('copy_null_id'))
    , 'fx_ind_perm,fx_ps_perm', 'copy in tenant B has the source permissions');

select pg_temp.expect_eq(
    (select string_agg(p.full_code::text, ',' order by p.full_code)
     from auth.perm_set_perm psp
              inner join auth.permission p on p.permission_id = psp.permission_id
     where psp.perm_set_id = pg_temp.ctx_int('copy_custom_id'))
    , 'fx_ind_perm,fx_ps_perm', 'copy with custom title has the source permissions');
