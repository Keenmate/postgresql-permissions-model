-- ============================================================================
-- SETUP
--   group     : group in tenant 1 with one manual member (member)
--   a         : tenant hard-deleted through unsecure.delete_tenant
--   b, c      : tenants soft-deleted through auth.delete_tenant
--   deleter   : holds tenants.delete_tenant in tenant 1 (may delete any tenant)
--   b_admin   : holds tenants.delete_tenant in tenant B only
--   nobody    : holds an unrelated permission in tenant 1
--
-- context keys: member, group, a, a_uuid, b, b_uuid, c, c_uuid, deleter, b_admin, nobody
-- ============================================================================
do
$$
declare
    __a int := pg_temp.new_tenant('a');
    __b int := pg_temp.new_tenant('b');
    __c int := pg_temp.new_tenant('c');
begin
    perform pg_temp.add_member(pg_temp.new_group('group', 1), pg_temp.new_user('member'), 1);

    perform pg_temp.ctx_set('a_uuid', (select uuid from auth.tenant where tenant_id = __a));
    perform pg_temp.ctx_set('b_uuid', (select uuid from auth.tenant where tenant_id = __b));
    perform pg_temp.ctx_set('c_uuid', (select uuid from auth.tenant where tenant_id = __c));

    perform pg_temp.new_admin('deleter', 1, array['tenants.delete_tenant']);
    perform pg_temp.new_admin('b_admin', __b, array['tenants.delete_tenant']);
    perform pg_temp.new_admin('nobody', 1, array['users.read_users']);
end;
$$;
