-- ============================================================================
-- SETUP: test users, permissions, perm set and group for permission checks
--   pchk_user1        - holds pchk_test_perm_set (perm_a, perm_b) in tenant 1
--   pchk_user2        - no permissions
--   pchk_del_user     - deleted without blacklist
--   pchk_del_bl_user  - deleted with blacklist
--
-- context keys: user1, user2, delete_user, delete_bl_user
-- ============================================================================
do $$
declare
    __u           record;
    __id          bigint;
    __perm_a      int;
    __perm_b      int;
    __perm_set_id int;
begin
    for __u in select *
               from (values ('user1', 'pchk_user1', 'Perm Check User 1', 'pchk1@test.com'),
                            ('user2', 'pchk_user2', 'Perm Check User 2', 'pchk2@test.com'),
                            ('delete_user', 'pchk_del_user', 'Perm Check Delete User', 'pchk_del@test.com'),
                            ('delete_bl_user', 'pchk_del_bl_user', 'Perm Check Delete BL User', 'pchk_del_bl@test.com'))
                        v(key, username, display_name, email)
    loop
        insert into auth.user_info (created_by, updated_by, user_type_code, username, original_username, display_name, email, is_active, can_login)
        values ('pchk_test', 'pchk_test', 'normal', __u.username, __u.username, __u.display_name, __u.email, true, true)
        returning user_id into __id;
        perform pg_temp.ctx_set(__u.key, __id);
    end loop;

    insert into auth.permission (created_by, updated_by, code, full_code, node_path, is_assignable)
    values ('pchk_test', 'pchk_test', 'pchk_test_perm_a', 'pchk_test_perm_a'::ltree, '998'::ltree, true),
           ('pchk_test', 'pchk_test', 'pchk_test_perm_b', 'pchk_test_perm_b'::ltree, '997'::ltree, true)
    on conflict do nothing;
    select permission_id into __perm_a from auth.permission where code = 'pchk_test_perm_a';
    select permission_id into __perm_b from auth.permission where code = 'pchk_test_perm_b';

    insert into auth.perm_set (created_by, updated_by, tenant_id, code, is_assignable)
    values ('pchk_test', 'pchk_test', 1, 'pchk_test_perm_set', true)
    on conflict do nothing;
    select perm_set_id into __perm_set_id from auth.perm_set where code = 'pchk_test_perm_set' and tenant_id = 1;

    insert into auth.perm_set_perm (created_by, perm_set_id, permission_id)
    values ('pchk_test', __perm_set_id, __perm_a), ('pchk_test', __perm_set_id, __perm_b)
    on conflict do nothing;

    -- user1 holds both permissions through the perm set
    insert into auth.permission_assignment (created_by, tenant_id, user_id, perm_set_id)
    values ('pchk_test', 1, pg_temp.ctx_bigint('user1'), __perm_set_id)
    on conflict do nothing;

    insert into auth.user_group (created_by, updated_by, tenant_id, title, code, is_assignable, is_active)
    values ('pchk_test', 'pchk_test', 1, 'Perm Check Group', 'pchk_test_group', true, true)
    on conflict do nothing;
end $$;
