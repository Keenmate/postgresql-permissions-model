-- ============================================================================
-- unsecure.copy_perm_set with NULL _new_title (bug regression)
--   copies to a second tenant, the title is derived from the source
-- ============================================================================
do $$
declare
    __copied_id int;
begin
    insert into auth.tenant (created_by, updated_by, title, code)
    values ('perm_crud_test', 'perm_crud_test', 'PC Copy Target Tenant', 'pc_copy_target')
    on conflict do nothing;

    select ps.perm_set_id
    from unsecure.copy_perm_set('perm_crud_test', 1, 'pc-corr-14', pg_temp.ctx_get('perm_set_code'), 1,
        (select tenant_id from auth.tenant where code = 'pc_copy_target'), null) ps
    into __copied_id;

    perform pg_temp.expect_true(__copied_id is not null, 'copy_perm_set with NULL title succeeded');
end $$;

-- ============================================================================
-- unsecure.copy_perm_set with provided _new_title
-- ============================================================================
do $$
declare
    __copied_id   int;
    __copied_code text;
begin
    select ps.perm_set_id, ps.code
    from unsecure.copy_perm_set('perm_crud_test', 1, 'pc-corr-15', pg_temp.ctx_get('perm_set_code'), 1, 1, 'PC Copied Perm Set Custom') ps
    into __copied_id, __copied_code;

    perform pg_temp.ctx_set('copied_custom_perm_set_id', __copied_id);
    perform pg_temp.assert_not_null(__copied_id, 'copied perm set id');
    perform pg_temp.expect_eq(__copied_code, 'pc_copied_perm_set_custom', 'copy_perm_set with custom title');
end $$;

-- ============================================================================
-- copied perm set inherits permissions from source
-- ============================================================================
do $$
declare
    __source_count int;
    __copy_count   int;
begin
    select count(*) into __source_count from auth.perm_set_perm where perm_set_id = pg_temp.ctx_int('perm_set_id');
    select count(*) into __copy_count from auth.perm_set_perm where perm_set_id = pg_temp.ctx_int('copied_custom_perm_set_id');

    perform pg_temp.assert_true(__copy_count > 0, 'copied perm set has permissions');
    perform pg_temp.expect_eq(__copy_count, __source_count, 'copied perm set has the same permissions as source');
end $$;
