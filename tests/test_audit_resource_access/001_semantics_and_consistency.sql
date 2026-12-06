-- ============================================================================
-- Every candidate: has_resource_access gives the expected answer, and
-- filter_accessible_resources and get_resource_access_flags agree with it.
-- ============================================================================

-- U's read access to one candidate (a key, or a path when _path is set)
create or replace function pg_temp.d14_has(_type text, _id jsonb, _path text) returns boolean
    language sql
as
$$
select auth.has_resource_access(pg_temp.ctx_bigint('u'), 'c', _type, _id, 'read', pg_temp.ctx_int('t'), false, _path);
$$;

-- filter_accessible_resources and get_resource_access_flags give the same answer as has_resource_access
create or replace function pg_temp.d14_agree(_type text, _id jsonb, _path text) returns void
    language plpgsql
as
$$
declare
    __t   int    := pg_temp.ctx_int('t');
    __u   bigint := pg_temp.ctx_bigint('u');
    __has boolean := pg_temp.d14_has(_type, _id, _path);
    __flt boolean;
    __flg boolean;
begin
    if _path is null then
        __flt := exists(select from auth.filter_accessible_resources(__u, 'c', _type, array[_id], 'read', __t) f
                        where f.__resource_id = _id);
    else
        __flt := exists(select from auth.filter_accessible_resources(__u, 'c', _type, null, 'read', __t, array[_path]) f
                        where f.__resource_id = jsonb_build_object('path', _path));
    end if;
    __flg := exists(select from auth.get_resource_access_flags(__u, 'c', _type, case when _path is null then _id end, __t, _path) f
                    where f.__access_flag = 'read');

    perform pg_temp.expect_eq(jsonb_build_object('filter', __flt, 'flags', __flg), jsonb_build_object('filter', __has, 'flags', __has)
        , format('%s %s %s - filter and flags agree', _type, _id, coalesce(_path, '')));
end;
$$;

select pg_temp.expect_eq(pg_temp.d14_has('d14_proj.doc', '{"proj":1,"doc":5}', null), false, 'd14_proj.doc {"proj":1,"doc":5} - user deny on the project beats user grant on the doc');
select pg_temp.d14_agree('d14_proj.doc', '{"proj":1,"doc":5}', null);
select pg_temp.expect_eq(pg_temp.d14_has('d14_proj.doc', '{"proj":2,"doc":7}', null), true, 'd14_proj.doc {"proj":2,"doc":7} - partial key {proj:2} on the doc type covers doc 7');
select pg_temp.d14_agree('d14_proj.doc', '{"proj":2,"doc":7}', null);
select pg_temp.expect_eq(pg_temp.d14_has('d14_proj.doc', '{"proj":3,"doc":1}', null), false, 'd14_proj.doc {"proj":3,"doc":1} - user deny on the doc beats group grant on the project');
select pg_temp.d14_agree('d14_proj.doc', '{"proj":3,"doc":1}', null);
select pg_temp.expect_eq(pg_temp.d14_has('d14_proj.doc', '{"proj":3,"doc":9}', null), true, 'd14_proj.doc {"proj":3,"doc":9} - group grant on the project covers another doc');
select pg_temp.d14_agree('d14_proj.doc', '{"proj":3,"doc":9}', null);
select pg_temp.expect_eq(pg_temp.d14_has('d14_proj.doc', '{"proj":4,"doc":2}', null), false, 'd14_proj.doc {"proj":4,"doc":2} - group deny on the project beats user grant on the doc');
select pg_temp.d14_agree('d14_proj.doc', '{"proj":4,"doc":2}', null);
select pg_temp.expect_eq(pg_temp.d14_has('d14_proj.doc', '{"proj":5,"doc":3}', null), true, 'd14_proj.doc {"proj":5,"doc":3} - user grant on the project covers its docs');
select pg_temp.d14_agree('d14_proj.doc', '{"proj":5,"doc":3}', null);
select pg_temp.expect_eq(pg_temp.d14_has('d14_proj', '{"proj":5}', null), true, 'd14_proj {"proj":5} - user grant on the project itself');
select pg_temp.d14_agree('d14_proj', '{"proj":5}', null);
select pg_temp.expect_eq(pg_temp.d14_has('d14_proj.doc', '{"proj":6,"doc":4}', null), false, 'd14_proj.doc {"proj":6,"doc":4} - G1 deny on all docs of the project beats G2 grant on the project');
select pg_temp.d14_agree('d14_proj.doc', '{"proj":6,"doc":4}', null);
select pg_temp.expect_eq(pg_temp.d14_has('d14_proj', '{"proj":6}', null), true, 'd14_proj {"proj":6} - the G1 deny is on docs only; the project itself stays readable');
select pg_temp.d14_agree('d14_proj', '{"proj":6}', null);
select pg_temp.expect_eq(pg_temp.d14_has('d14_proj.doc', '{"proj":7,"doc":1}', null), false, 'd14_proj.doc {"proj":7,"doc":1} - a write grant gives no read');
select pg_temp.d14_agree('d14_proj.doc', '{"proj":7,"doc":1}', null);
select pg_temp.expect_eq(pg_temp.d14_has('d14_proj.doc', '{"proj":8,"doc":1}', null), false, 'd14_proj.doc {"proj":8,"doc":1} - no rules at all');
select pg_temp.d14_agree('d14_proj.doc', '{"proj":8,"doc":1}', null);
select pg_temp.expect_eq(pg_temp.d14_has('d14_fs', '{}', 'a.b.c'), true, 'd14_fs a.b.c - path grant on a.b covers a.b.c');
select pg_temp.d14_agree('d14_fs', '{}', 'a.b.c');
select pg_temp.expect_eq(pg_temp.d14_has('d14_fs', '{}', 'a.c'), false, 'd14_fs a.c - path grant on a.b does not cover a.c');
select pg_temp.d14_agree('d14_fs', '{}', 'a.c');
select pg_temp.expect_eq(pg_temp.d14_has('d14_fs', '{}', 'x.y.z'), false, 'd14_fs x.y.z - group deny on path x beats user grant on x.y');
select pg_temp.d14_agree('d14_fs', '{}', 'x.y.z');

-- ============================================================================
-- Matrix and the accessible-resources list follow the same rules
-- ============================================================================

-- project 5: read on the project and, inherited, on its docs
select pg_temp.expect_true(exists(select from auth.get_resource_access_matrix(pg_temp.ctx_bigint('u'), 'c', 'd14_proj', '{"proj":5}', pg_temp.ctx_int('t')) m
                                  where m.__resource_type = 'd14_proj.doc' and m.__access_flag = 'read')
    , 'matrix: project 5 grants read on its docs');

-- project 4: group deny on the project - nothing readable
select pg_temp.expect_false(exists(select from auth.get_resource_access_matrix(pg_temp.ctx_bigint('u'), 'c', 'd14_proj', '{"proj":4}', pg_temp.ctx_int('t')) m
                                   where m.__access_flag = 'read')
    , 'matrix: project 4 (group deny) shows no read');

-- project 6: G1 deny on docs only - project read, docs not
with m as (select * from auth.get_resource_access_matrix(pg_temp.ctx_bigint('u'), 'c', 'd14_proj', '{"proj":6}', pg_temp.ctx_int('t')))
select pg_temp.expect_eq(jsonb_build_object(
                             'project', exists(select from m where m.__resource_type = 'd14_proj' and m.__access_flag = 'read'),
                             'docs', exists(select from m where m.__resource_type = 'd14_proj.doc' and m.__access_flag = 'read'))
    , '{"project": true, "docs": false}'::jsonb, 'matrix: project 6 readable, its docs not');

-- U's readable docs, as a jsonb array of resource ids
create or replace function pg_temp.d14_accessible_docs() returns jsonb
    language sql
as
$$
select coalesce(jsonb_agg(r.__resource_id order by r.__resource_id::text), '[]')
from auth.get_user_accessible_resources(pg_temp.ctx_bigint('u'), 'c', pg_temp.ctx_bigint('u'), 'd14_proj.doc', 'read', pg_temp.ctx_int('t')) r;
$$;

select pg_temp.expect_eq(jsonb_build_object('doc 5', __ids @> '[{"proj": 1, "doc": 5}]', 'doc 2', __ids @> '[{"proj": 4, "doc": 2}]')
    , '{"doc 5": false, "doc 2": false}'::jsonb, 'accessible list leaves out docs denied at the project level')
from pg_temp.d14_accessible_docs() __ids;

-- proj 2: partial key on the doc type; proj 3: group grant on the project (the
-- doc 1 deny is for one doc); proj 5: user grant on the project. proj 6 is gone
-- (G1 denies its docs), proj 1 / proj 4 docs are denied at the project level.
select pg_temp.expect_eq(pg_temp.d14_accessible_docs()
    , '[{"proj": 2}, {"proj": 3}, {"proj": 5}]'::jsonb
    , 'accessible list is exactly the partial key and the project grants (2, 3, 5)');

-- ============================================================================
-- Groups can be denied through the API
-- ============================================================================
-- a caller without resources.deny_access is refused (U holds no permission)
select pg_temp.expect_raises('select * from auth.deny_resource_access(''t'', {u}, ''c'', ''d14_proj'', ''{"proj":5}'', null, array[''read''], {t}, null, {g2})'
    , '32001', 'a user without resources.deny_access cannot deny');

-- tenant B's admin (resources.deny_access in B only) cannot deny in tenant T
select pg_temp.expect_raises('select * from auth.deny_resource_access(''t'', {admin_b}, ''c'', ''d14_proj'', ''{"proj":5}'', null, array[''read''], {t}, null, {g2})'
    , '32001', 'tenant B''s admin cannot deny in tenant T');

select * from auth.deny_resource_access('t', pg_temp.ctx_bigint('admin'), 'c', 'd14_proj', '{"proj":5}', null, array['read'], pg_temp.ctx_int('t'), null, pg_temp.ctx_int('g2'));

select pg_temp.expect_false(pg_temp.d14_has('d14_proj.doc', '{"proj":5,"doc":3}', null), 'group deny on project 5 beats the user grant');
