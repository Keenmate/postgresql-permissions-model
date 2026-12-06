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
do $$
declare
    __before int;
begin
    -- 2 templates with source 'fs_tmpl_test'
    perform auth.ensure_invitation_templates('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"code": "fs_tmpl_alpha", "title": "FS Alpha"}, {"code": "fs_tmpl_beta", "title": "FS Beta"}]'::jsonb
        , 1, 'fs_tmpl_test');

    select count(*) into __before from auth.invitation_template where source = 'fs_tmpl_test' and tenant_id = 1;

    -- only 1 template, _is_final_state defaults to false
    perform auth.ensure_invitation_templates('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"code": "fs_tmpl_alpha", "title": "FS Alpha"}]'::jsonb, 1, 'fs_tmpl_test');

    perform pg_temp.expect_eq(
        jsonb_build_object('before', __before, 'after', (select count(*) from auth.invitation_template where source = 'fs_tmpl_test' and tenant_id = 1))
        , '{"before": 2, "after": 2}'::jsonb
        , 'Default mode did not remove templates');
end $$;

-- ============================================================================
-- _is_final_state=true removes unlisted same-source templates
-- ============================================================================
-- only Alpha, final_state=true => Beta is removed
do $$
begin
    perform auth.ensure_invitation_templates('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"code": "fs_tmpl_alpha", "title": "FS Alpha"}]'::jsonb, 1, 'fs_tmpl_test', true);
end $$;

select pg_temp.expect_eq(
    jsonb_build_object(
        'count', (select count(*) from auth.invitation_template where source = 'fs_tmpl_test' and tenant_id = 1),
        'alpha', exists(select 1 from auth.invitation_template where code = 'fs_tmpl_alpha' and tenant_id = 1),
        'beta', exists(select 1 from auth.invitation_template where code = 'fs_tmpl_beta' and tenant_id = 1))
    , '{"count": 1, "alpha": true, "beta": false}'::jsonb
    , 'Final state removed Beta');

-- ============================================================================
-- _is_final_state=true does NOT remove different-source templates
-- ============================================================================
do $$
begin
    perform auth.ensure_invitation_templates('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"code": "other_src_tmpl", "title": "Other Source"}]'::jsonb, 1, 'other_tmpl_source');

    -- final state for the 'fs_tmpl_test' source
    perform auth.ensure_invitation_templates('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"code": "fs_tmpl_alpha", "title": "FS Alpha"}]'::jsonb, 1, 'fs_tmpl_test', true);
end $$;

select pg_temp.expect_eq((select count(*) from auth.invitation_template where source = 'other_tmpl_source' and tenant_id = 1)
    , 1::bigint, 'Different source template untouched');

-- ============================================================================
-- _is_final_state=true cascades to template actions
-- ============================================================================
do $$
declare
    __doomed_id int;
begin
    -- a doomed template with actions
    perform auth.ensure_invitation_templates('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
        '[{
            "code": "fs_doomed_tmpl",
            "title": "Doomed Template",
            "actions": [
                {"action_type_code": "add_tenant_user", "phase_code": "on_accept", "sequence": 0},
                {"action_type_code": "notify_inviter", "phase_code": "on_reject", "sequence": 0}
            ]
        }]'::jsonb, 1, 'fs_tmpl_test');

    select template_id into __doomed_id
    from auth.invitation_template where code = 'fs_doomed_tmpl' and tenant_id = 1;

    -- setup check, no case of its own
    perform pg_temp.assert_eq((select count(*) from auth.invitation_template_action where template_id = __doomed_id)
        , 2::bigint, 'Setup - 2 actions');

    -- the doomed template removed via final_state
    perform auth.ensure_invitation_templates('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"code": "fs_tmpl_alpha", "title": "FS Alpha"}]'::jsonb, 1, 'fs_tmpl_test', true);

    perform pg_temp.expect_eq(
        jsonb_build_object(
            'tmpl', exists(select 1 from auth.invitation_template where template_id = __doomed_id),
            'actions', (select count(*) from auth.invitation_template_action where template_id = __doomed_id))
        , '{"tmpl": false, "actions": 0}'::jsonb
        , 'Template and actions removed');
end $$;
