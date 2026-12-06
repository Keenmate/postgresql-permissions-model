-- ============================================================================
-- _is_final_state=true with null source raises error
-- ============================================================================
-- the original block matched the message '_source is required ...' (a plain raise exception, P0001)
select pg_temp.expect_raises('select * from auth.ensure_invitation_templates(''test_ef'', {ensurer}, ''test_ensure_functions''
        , ''[{"code": "dummy_tmpl", "title": "Dummy"}]''::jsonb, 1, null, true)'
    , 'P0001', 'Correctly raised error for null source');

-- ============================================================================
-- Default does NOT remove templates
-- ============================================================================
-- 2 templates with source 'fs_tmpl_test'
select auth.ensure_invitation_templates('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
    , '[{"code": "fs_tmpl_alpha", "title": "FS Alpha"}, {"code": "fs_tmpl_beta", "title": "FS Beta"}]'::jsonb
    , 1, 'fs_tmpl_test');

select pg_temp.expect_eq(
    (select string_agg(it.code, ',' order by it.code) from auth.invitation_template it where it.source = 'fs_tmpl_test' and it.tenant_id = 1)
    , 'fs_tmpl_alpha,fs_tmpl_beta', '2 templates created with source fs_tmpl_test');

-- only 1 template, _is_final_state defaults to false
select auth.ensure_invitation_templates('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
    , '[{"code": "fs_tmpl_alpha", "title": "FS Alpha"}]'::jsonb, 1, 'fs_tmpl_test');

select pg_temp.expect_eq(
    (select string_agg(it.code, ',' order by it.code) from auth.invitation_template it where it.source = 'fs_tmpl_test' and it.tenant_id = 1)
    , 'fs_tmpl_alpha,fs_tmpl_beta', 'Default mode did not remove templates');

-- ============================================================================
-- _is_final_state=true removes unlisted same-source templates
-- ============================================================================
-- only Alpha, final_state=true => Beta is removed
select auth.ensure_invitation_templates('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
    , '[{"code": "fs_tmpl_alpha", "title": "FS Alpha"}]'::jsonb, 1, 'fs_tmpl_test', true);

select pg_temp.expect_eq(
    (select string_agg(it.code, ',' order by it.code) from auth.invitation_template it where it.source = 'fs_tmpl_test' and it.tenant_id = 1)
    , 'fs_tmpl_alpha', 'Final state removed Beta');

-- ============================================================================
-- _is_final_state=true does NOT remove different-source templates
-- ============================================================================
select auth.ensure_invitation_templates('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
    , '[{"code": "other_src_tmpl", "title": "Other Source"}]'::jsonb, 1, 'other_tmpl_source');

-- final state for the 'fs_tmpl_test' source, the other-source template exists now
select auth.ensure_invitation_templates('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
    , '[{"code": "fs_tmpl_alpha", "title": "FS Alpha"}]'::jsonb, 1, 'fs_tmpl_test', true);

select pg_temp.expect_eq(
    (select string_agg(it.code, ',' order by it.code) from auth.invitation_template it where it.source = 'other_tmpl_source' and it.tenant_id = 1)
    , 'other_src_tmpl', 'Different source template untouched');

-- ============================================================================
-- _is_final_state=true cascades to template actions
-- ============================================================================
-- a doomed template with actions
select auth.ensure_invitation_templates('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
    '[{
        "code": "fs_doomed_tmpl",
        "title": "Doomed Template",
        "actions": [
            {"action_type_code": "add_tenant_user", "phase_code": "on_accept", "sequence": 0},
            {"action_type_code": "notify_inviter", "phase_code": "on_reject", "sequence": 0}
        ]
    }]'::jsonb, 1, 'fs_tmpl_test');

select pg_temp.ctx_set('doomed_tmpl'
    , (select it.template_id from auth.invitation_template it where it.code = 'fs_doomed_tmpl' and it.tenant_id = 1));

select pg_temp.expect_eq(
    (select string_agg(ita.action_type_code || '@' || ita.phase_code, ',' order by ita.action_type_code)
     from auth.invitation_template_action ita where ita.template_id = pg_temp.ctx_int('doomed_tmpl'))
    , 'add_tenant_user@on_accept,notify_inviter@on_reject', 'the doomed template has 2 actions before the final state');

-- the doomed template removed via final_state
select auth.ensure_invitation_templates('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
    , '[{"code": "fs_tmpl_alpha", "title": "FS Alpha"}]'::jsonb, 1, 'fs_tmpl_test', true);

select pg_temp.expect_eq(
    jsonb_build_object(
        'tmpl', exists(select 1 from auth.invitation_template where template_id = pg_temp.ctx_int('doomed_tmpl')),
        'actions', (select count(*) from auth.invitation_template_action where template_id = pg_temp.ctx_int('doomed_tmpl')))
    , '{"tmpl": false, "actions": 0}'::jsonb
    , 'Template and actions removed');
