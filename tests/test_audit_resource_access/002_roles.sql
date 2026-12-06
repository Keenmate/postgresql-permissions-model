-- ============================================================================
-- Resource roles (bundles of flags) follow the same rules as direct grants:
-- a role on a folder covers everything below it, group roles count, a deny
-- above takes away exactly the denied flag, an inactive role grants nothing.
-- Folder model on d14_fs (path based):
--   r1.folder_a : U has role d14_editor (read, write); G1 denies write on r1
--   r2.folder_a : U has role d14_editor, no deny
--   r3          : G2 has role d14_editor
--   r4          : U has role d14_old (read), which is switched off
-- ============================================================================
insert into const.resource_type_flag (resource_type_code, access_flag_code) values ('d14_fs', 'write')
on conflict do nothing;
insert into const.resource_role (code, resource_type, is_active, source) values
    ('d14_editor', 'd14_fs', true,  'd14'),
    ('d14_old',    'd14_fs', false, 'd14');
insert into const.resource_role_flag (resource_role_code, access_flag_code) values
    ('d14_editor', 'read'), ('d14_editor', 'write'), ('d14_old', 'read');

insert into auth.resource_role_assignment (created_by, updated_by, tenant_id, resource_type, root_type, resource_id, resource_path, user_id, user_group_id, role_code) values
    ('d14', 'd14', pg_temp.ctx_int('t'), 'd14_fs', 'd14_fs', '{}', 'r1.folder_a', pg_temp.ctx_bigint('u'), null,                 'd14_editor'),
    ('d14', 'd14', pg_temp.ctx_int('t'), 'd14_fs', 'd14_fs', '{}', 'r2.folder_a', pg_temp.ctx_bigint('u'), null,                 'd14_editor'),
    ('d14', 'd14', pg_temp.ctx_int('t'), 'd14_fs', 'd14_fs', '{}', 'r3',          null,                    pg_temp.ctx_int('g2'), 'd14_editor'),
    ('d14', 'd14', pg_temp.ctx_int('t'), 'd14_fs', 'd14_fs', '{}', 'r4',          pg_temp.ctx_bigint('u'), null,                 'd14_old');

insert into auth.resource_access (created_by, updated_by, tenant_id, resource_type, root_type, resource_id, resource_path, user_id, user_group_id, access_flag, is_deny) values
    ('d14', 'd14', pg_temp.ctx_int('t'), 'd14_fs', 'd14_fs', '{}', 'r1', null, pg_temp.ctx_int('g1'), 'write', true);

-- U's access to a path with one flag
create or replace function pg_temp.d14_fs_has(_path text, _flag text) returns boolean
    language sql
as
$$
select auth.has_resource_access(pg_temp.ctx_bigint('u'), 'c', 'd14_fs', '{}', _flag, pg_temp.ctx_int('t'), false, _path);
$$;

-- filter_accessible_resources and get_resource_access_flags give the same answer as has_resource_access
create or replace function pg_temp.d14_fs_agree(_path text, _flag text) returns void
    language plpgsql
as
$$
declare
    __t   int    := pg_temp.ctx_int('t');
    __u   bigint := pg_temp.ctx_bigint('u');
    __has boolean := pg_temp.d14_fs_has(_path, _flag);
    __flt boolean := exists(select from auth.filter_accessible_resources(__u, 'c', 'd14_fs', null, _flag, __t, array[_path]));
    __flg boolean := exists(select from auth.get_resource_access_flags(__u, 'c', 'd14_fs', null, __t, _path) f
                            where f.__access_flag = _flag);
begin
    perform pg_temp.expect_eq(jsonb_build_object('filter', __flt, 'flags', __flg), jsonb_build_object('filter', __has, 'flags', __has)
        , format('%s %s - filter and flags agree', _path, _flag));
end;
$$;

select pg_temp.expect_eq(pg_temp.d14_fs_has('r2.folder_a.hroch', 'read'), true, 'r2.folder_a.hroch read - role on the folder covers a file in it (read)');
select pg_temp.d14_fs_agree('r2.folder_a.hroch', 'read');
select pg_temp.expect_eq(pg_temp.d14_fs_has('r2.folder_a.hroch', 'write'), true, 'r2.folder_a.hroch write - role on the folder covers a file in it (write)');
select pg_temp.d14_fs_agree('r2.folder_a.hroch', 'write');
select pg_temp.expect_eq(pg_temp.d14_fs_has('r2.folder_a.sub.deep', 'write'), true, 'r2.folder_a.sub.deep write - role on the folder covers any depth');
select pg_temp.d14_fs_agree('r2.folder_a.sub.deep', 'write');
select pg_temp.expect_eq(pg_temp.d14_fs_has('r2.folder_b.x', 'read'), false, 'r2.folder_b.x read - role on folder_a does not cover folder_b');
select pg_temp.d14_fs_agree('r2.folder_b.x', 'read');
select pg_temp.expect_eq(pg_temp.d14_fs_has('r1.folder_a.hroch', 'read'), true, 'r1.folder_a.hroch read - group deny on write above keeps the role''s read');
select pg_temp.d14_fs_agree('r1.folder_a.hroch', 'read');
select pg_temp.expect_eq(pg_temp.d14_fs_has('r1.folder_a.hroch', 'write'), false, 'r1.folder_a.hroch write - group deny on write above removes the role''s write');
select pg_temp.d14_fs_agree('r1.folder_a.hroch', 'write');
select pg_temp.expect_eq(pg_temp.d14_fs_has('r3.any.file', 'write'), true, 'r3.any.file write - a group''s role counts for its members');
select pg_temp.d14_fs_agree('r3.any.file', 'write');
select pg_temp.expect_eq(pg_temp.d14_fs_has('r4.file', 'read'), false, 'r4.file read - an inactive role grants nothing');
select pg_temp.d14_fs_agree('r4.file', 'read');

-- the flags call names the role as the source
select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('flag', f.__access_flag, 'source', f.__source) order by f.__access_flag, f.__source)
     from auth.get_resource_access_flags(pg_temp.ctx_bigint('u'), 'c', 'd14_fs', null, pg_temp.ctx_int('t'), 'r2.folder_a.hroch') f)
    , '[{"flag": "read", "source": "role:d14_editor"}, {"flag": "write", "source": "role:d14_editor"}]'::jsonb
    , 'flags are exactly read and write, both with role:d14_editor as the source');
