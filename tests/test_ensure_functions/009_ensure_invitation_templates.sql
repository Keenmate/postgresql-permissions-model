-- ============================================================================
-- permissions: invitations.manage_templates in _tenant_id
-- ============================================================================
select pg_temp.expect_raises('select * from auth.ensure_invitation_templates(''test_ef'', {nobody}, ''test_ensure_functions''
        , ''[{"code": "ef_denied", "title": "Denied"}]''::jsonb, 1, ''ef_test'')'
    , '32001', 'a user without permission cannot ensure invitation templates');

select pg_temp.expect_raises('select * from auth.ensure_invitation_templates(''test_ef'', {admin_b}, ''test_ensure_functions''
        , ''[{"code": "ef_denied", "title": "Denied"}]''::jsonb, 1, ''ef_test'')'
    , '32001', 'tenant-B admin cannot ensure invitation templates in tenant 1');

select pg_temp.expect_count('select from auth.invitation_template where code = ''ef_denied'''
    , 0, 'no template created by the denied calls');

-- ============================================================================
-- Create new invitation templates with actions
-- ============================================================================
do $$
declare
    __returned int;
begin
    select count(*) into __returned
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
        ]'::jsonb, 1, 'ef_test');

    perform pg_temp.expect_eq(
        jsonb_build_object('returned', __returned
            , 'user', exists(select 1 from auth.invitation_template where code = 'ef_invite_user' and tenant_id = 1)
            , 'admin', exists(select 1 from auth.invitation_template where code = 'ef_invite_admin' and tenant_id = 1))
        , '{"returned": 2, "user": true, "admin": true}'::jsonb
        , 'Created 2 templates');
end $$;

-- ============================================================================
-- Actions were created correctly
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_object_agg(it.code, (select count(*) from auth.invitation_template_action ita where ita.template_id = it.template_id))
     from auth.invitation_template it
     where it.code in ('ef_invite_user', 'ef_invite_admin') and it.tenant_id = 1)
    , '{"ef_invite_user": 1, "ef_invite_admin": 2}'::jsonb
    , 'Actions correct (user=1, admin=2)');

-- ============================================================================
-- Idempotent (no duplicates on re-call)
-- ============================================================================
do $$
declare
    __before   int := (select count(*) from auth.invitation_template where code in ('ef_invite_user', 'ef_invite_admin') and tenant_id = 1);
    __returned int;
begin
    select count(*) into __returned
    from auth.ensure_invitation_templates('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"code": "ef_invite_user", "title": "Invite User"}, {"code": "ef_invite_admin", "title": "Invite Admin"}]'::jsonb
        , 1, 'ef_test');

    perform pg_temp.expect_eq(
        jsonb_build_object('count', (select count(*) from auth.invitation_template where code in ('ef_invite_user', 'ef_invite_admin') and tenant_id = 1)
            , 'returned', __returned)
        , jsonb_build_object('count', __before, 'returned', 2)
        , 'Idempotent');
end $$;

-- ============================================================================
-- Mix of existing and new templates
-- ============================================================================
do $$
declare
    __returned int;
begin
    select count(*) into __returned
    from auth.ensure_invitation_templates('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions',
        '[
            {"code": "ef_invite_user", "title": "Invite User"},
            {"code": "ef_invite_manager", "title": "Invite Manager", "default_message": "Welcome manager!"}
        ]'::jsonb, 1, 'ef_test');

    perform pg_temp.expect_eq(
        jsonb_build_object('returned', __returned
            , 'new', exists(select 1 from auth.invitation_template where code = 'ef_invite_manager' and tenant_id = 1))
        , '{"returned": 2, "new": true}'::jsonb
        , 'Mix of existing+new');
end $$;

-- ============================================================================
-- Template without actions
-- ============================================================================
do $$
declare
    __returned int;
begin
    select count(*) into __returned
    from auth.ensure_invitation_templates('test_ef', pg_temp.ctx_bigint('ensurer'), 'test_ensure_functions'
        , '[{"code": "ef_no_actions", "title": "No Actions Template"}]'::jsonb, 1, 'ef_test');

    perform pg_temp.expect_eq(
        jsonb_build_object('returned', __returned
            , 'actions', (select count(*)
                          from auth.invitation_template_action ita
                                   inner join auth.invitation_template it on it.template_id = ita.template_id
                          where it.code = 'ef_no_actions' and it.tenant_id = 1))
        , '{"returned": 1, "actions": 0}'::jsonb
        , 'Template created with no actions');
end $$;

-- ============================================================================
-- Source stored on created templates
-- ============================================================================
select pg_temp.expect_eq(
    (select it.source from auth.invitation_template it where it.code = 'ef_invite_user' and it.tenant_id = 1)
    , 'ef_test', 'Source stored correctly (source=ef_test)');
