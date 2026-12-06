-- ============================================================================
-- permissions: invitations.manage_templates in _tenant_id
-- ============================================================================
select pg_temp.expect_raises('select * from auth.ensure_invitation_templates(''test_ef'', {nobody}, ''test_ensure_functions''
        , ''[{"code": "ef_denied", "title": "Denied"}]''::jsonb, 1, ''ef_test'')'
    , '32001', 'a user without permission cannot ensure invitation templates');

select pg_temp.expect_raises('select * from auth.ensure_invitation_templates(''test_ef'', {admin_b}, ''test_ensure_functions''
        , ''[{"code": "ef_denied", "title": "Denied"}]''::jsonb, 1, ''ef_test'')'
    , '32001', 'tenant-B admin cannot ensure invitation templates in tenant 1');

-- ============================================================================
-- Create new invitation templates with actions
-- ============================================================================
select pg_temp.ctx_set('tmpl_created', (select string_agg(r.__code, ',' order by r.__code)
    from auth.ensure_invitation_templates('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
        '[
            {
                "code": "ef_invite_user",
                "title": "Invite User",
                "description": "Basic user invitation",
                "default_message": "Welcome!",
                "actions": [
                    {"action_type_code": "add_tenant_user", "phase_code": "on_accept", "condition_code": "user_not_in_tenant", "sequence": 0}
                ]
            },
            {
                "code": "ef_invite_admin",
                "title": "Invite Admin",
                "description": "Admin invitation with perm set",
                "default_message": "Welcome admin!",
                "actions": [
                    {"action_type_code": "add_tenant_user", "phase_code": "on_accept", "condition_code": "user_not_in_tenant", "sequence": 0},
                    {"action_type_code": "assign_perm_set", "phase_code": "on_accept", "sequence": 1, "payload_template": {"perm_set_code": "viewer"}}
                ]
            }
        ]'::jsonb, 1, 'ef_test') r));

select pg_temp.expect_eq(
    jsonb_build_object('returned', pg_temp.ctx_get('tmpl_created')
        , 'stored', (select string_agg(it.code, ',' order by it.code) from auth.invitation_template it
                     where it.code in ('ef_invite_user', 'ef_invite_admin') and it.tenant_id = 1))
    , '{"returned": "ef_invite_admin,ef_invite_user", "stored": "ef_invite_admin,ef_invite_user"}'::jsonb
    , 'Created 2 templates');

-- ============================================================================
-- Actions were created correctly
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_object_agg(it.code, (select string_agg(ita.action_type_code || '@' || ita.sequence, ',' order by ita.sequence)
                                       from auth.invitation_template_action ita where ita.template_id = it.template_id))
     from auth.invitation_template it
     where it.code in ('ef_invite_user', 'ef_invite_admin') and it.tenant_id = 1)
    , '{"ef_invite_user": "add_tenant_user@0", "ef_invite_admin": "add_tenant_user@0,assign_perm_set@1"}'::jsonb
    , 'Actions correct (user: add_tenant_user, admin: add_tenant_user + assign_perm_set)');

-- ============================================================================
-- Idempotent (no duplicates on re-call)
-- ============================================================================
select pg_temp.expect_eq(
    (select string_agg(r.__template_id::text, ',' order by r.__template_id)
     from auth.ensure_invitation_templates('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"code": "ef_invite_user", "title": "Invite User"}, {"code": "ef_invite_admin", "title": "Invite Admin"}]'::jsonb
        , 1, 'ef_test') r)
    , (select string_agg(it.template_id::text, ',' order by it.template_id) from auth.invitation_template it
       where it.code in ('ef_invite_user', 'ef_invite_admin') and it.tenant_id = 1)
    , 'Idempotent - re-call returns the existing templates');

select pg_temp.expect_eq(
    (select jsonb_build_object('templates', (select count(*) from auth.invitation_template
                                             where code in ('ef_invite_user', 'ef_invite_admin') and tenant_id = 1)
         , 'actions', (select count(*) from auth.invitation_template_action ita
                                inner join auth.invitation_template it on it.template_id = ita.template_id
                       where it.code in ('ef_invite_user', 'ef_invite_admin') and it.tenant_id = 1)))
    , '{"templates": 2, "actions": 3}'::jsonb
    , 'Idempotent - no duplicate templates or actions');

-- ============================================================================
-- Mix of existing and new templates
-- ============================================================================
select pg_temp.ctx_set('tmpl_mixed', (select string_agg(r.__code, ',' order by r.__code)
    from auth.ensure_invitation_templates('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
        '[
            {"code": "ef_invite_user", "title": "Invite User"},
            {"code": "ef_invite_manager", "title": "Invite Manager", "default_message": "Welcome manager!"}
        ]'::jsonb, 1, 'ef_test') r));

select pg_temp.expect_eq(
    jsonb_build_object('returned', pg_temp.ctx_get('tmpl_mixed')
        , 'new', (select it.default_message from auth.invitation_template it where it.code = 'ef_invite_manager' and it.tenant_id = 1))
    , '{"returned": "ef_invite_manager,ef_invite_user", "new": "Welcome manager!"}'::jsonb
    , 'Mix of existing+new');

-- ============================================================================
-- Template without actions
-- ============================================================================
select pg_temp.ctx_set('tmpl_no_actions', (select string_agg(r.__code, ',')
    from auth.ensure_invitation_templates('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"code": "ef_no_actions", "title": "No Actions Template"}]'::jsonb, 1, 'ef_test') r));

select pg_temp.expect_eq(
    jsonb_build_object('returned', pg_temp.ctx_get('tmpl_no_actions')
        , 'actions', (select count(*)
                      from auth.invitation_template_action ita
                               inner join auth.invitation_template it on it.template_id = ita.template_id
                      where it.code = 'ef_no_actions' and it.tenant_id = 1))
    , '{"returned": "ef_no_actions", "actions": 0}'::jsonb
    , 'Template created with no actions');

-- ============================================================================
-- Source stored on created templates
-- ============================================================================
select pg_temp.expect_eq(
    (select it.source from auth.invitation_template it where it.code = 'ef_invite_user' and it.tenant_id = 1)
    , 'ef_test', 'Source stored correctly (source=ef_test)');
