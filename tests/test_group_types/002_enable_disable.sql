-- each call stores its returned row in ctx 'r' in its own statement, so the journal case
-- after it does not depend on the check passing

-- ============================================================================
-- disable_user_group: permission and tenant checks
-- ============================================================================
select pg_temp.expect_raises('select auth.disable_user_group(''gt_test'', {reader}, ''gt-dis-d'', {group2}, {a})'
    , '32001', 'disable_user_group without groups.update_group');

select pg_temp.expect_raises('select auth.disable_user_group(''gt_test'', {admin_b}, ''gt-dis-e'', {group2}, {b})'
    , '33011', 'disable_user_group on A''s group by the admin of B');

select pg_temp.expect_eq((select is_active from auth.user_group where user_group_id = pg_temp.ctx_int('group2'))
    , true, 'denied disable calls left group2 active');

-- ============================================================================
-- disable_user_group sets is_active=false
-- ============================================================================
select pg_temp.ctx_set('r', (select to_jsonb(r) from auth.disable_user_group('gt_test', pg_temp.ctx_bigint('admin'), 'gt-dis1', pg_temp.ctx_int('group2'), pg_temp.ctx_int('a')) r));

select pg_temp.expect_eq(
    jsonb_build_object('id', (pg_temp.ctx_jsonb('r') ->> '__user_group_id')::int, 'is_active', pg_temp.ctx_jsonb('r') -> '__is_active'
                     , 'updated_by', pg_temp.ctx_jsonb('r') ->> '__updated_by'
                     , 'stored', (select is_active from auth.user_group where user_group_id = pg_temp.ctx_int('group2')))
    , jsonb_build_object('id', pg_temp.ctx_int('group2'), 'is_active', false, 'updated_by', 'gt_test', 'stored', false)
    , 'group disabled');

-- ============================================================================
-- disable_user_group journals action=disabled
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('action', j.data_payload ->> 'action', 'user_id', j.user_id, 'tenant_id', j.tenant_id))
     from public.journal j
     where j.event_id = 13002 and j.correlation_id = 'gt-dis1' and j.keys ->> 'group' = pg_temp.ctx_get('group2'))
    , jsonb_build_array(jsonb_build_object('action', 'disabled', 'user_id', pg_temp.ctx_bigint('admin'), 'tenant_id', pg_temp.ctx_int('a')))
    , 'journal correct (disabled)');

-- ============================================================================
-- enable_user_group: permission and tenant checks, then sets is_active=true
-- ============================================================================
select pg_temp.expect_raises('select auth.enable_user_group(''gt_test'', {reader}, ''gt-ena-d'', {group2}, {a})'
    , '32001', 'enable_user_group without groups.update_group');

select pg_temp.expect_raises('select auth.enable_user_group(''gt_test'', {admin_b}, ''gt-ena-e'', {group2}, {b})'
    , '33011', 'enable_user_group on A''s group by the admin of B');

select pg_temp.expect_eq((select is_active from auth.user_group where user_group_id = pg_temp.ctx_int('group2'))
    , false, 'denied enable calls left group2 disabled');

select pg_temp.ctx_set('r', (select to_jsonb(r) from auth.enable_user_group('gt_test', pg_temp.ctx_bigint('admin'), 'gt-ena1', pg_temp.ctx_int('group2'), pg_temp.ctx_int('a')) r));

select pg_temp.expect_eq(
    jsonb_build_object('id', (pg_temp.ctx_jsonb('r') ->> '__user_group_id')::int, 'is_active', pg_temp.ctx_jsonb('r') -> '__is_active'
                     , 'stored', (select is_active from auth.user_group where user_group_id = pg_temp.ctx_int('group2')))
    , jsonb_build_object('id', pg_temp.ctx_int('group2'), 'is_active', true, 'stored', true)
    , 'group enabled');

-- ============================================================================
-- enable_user_group journals action=enabled
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('action', j.data_payload ->> 'action', 'user_id', j.user_id, 'tenant_id', j.tenant_id))
     from public.journal j
     where j.event_id = 13002 and j.correlation_id = 'gt-ena1' and j.keys ->> 'group' = pg_temp.ctx_get('group2'))
    , jsonb_build_array(jsonb_build_object('action', 'enabled', 'user_id', pg_temp.ctx_bigint('admin'), 'tenant_id', pg_temp.ctx_int('a')))
    , 'journal correct (enabled)');

-- ============================================================================
-- lock_user_group: permission and tenant checks, then sets is_assignable=false
-- ============================================================================
select pg_temp.expect_raises('select auth.lock_user_group(''gt_test'', {reader}, ''gt-lock-d'', {group3}, {a})'
    , '32001', 'lock_user_group without groups.lock_group');

select pg_temp.expect_raises('select auth.lock_user_group(''gt_test'', {admin_b}, ''gt-lock-e'', {group3}, {b})'
    , '33011', 'lock_user_group on A''s group by the admin of B');

select pg_temp.expect_eq((select is_assignable from auth.user_group where user_group_id = pg_temp.ctx_int('group3'))
    , true, 'denied lock calls left group3 assignable');

select pg_temp.ctx_set('r', (select to_jsonb(r) from auth.lock_user_group('gt_test', pg_temp.ctx_bigint('admin'), 'gt-lock1', pg_temp.ctx_int('group3'), pg_temp.ctx_int('a')) r));

select pg_temp.expect_eq(
    jsonb_build_object('id', (pg_temp.ctx_jsonb('r') ->> '__user_group_id')::int, 'is_assignable', pg_temp.ctx_jsonb('r') -> '__is_assignable'
                     , 'stored', (select is_assignable from auth.user_group where user_group_id = pg_temp.ctx_int('group3')))
    , jsonb_build_object('id', pg_temp.ctx_int('group3'), 'is_assignable', false, 'stored', false)
    , 'group locked');

-- ============================================================================
-- lock_user_group journals action=locked
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('action', j.data_payload ->> 'action', 'user_id', j.user_id, 'tenant_id', j.tenant_id))
     from public.journal j
     where j.event_id = 13002 and j.correlation_id = 'gt-lock1' and j.keys ->> 'group' = pg_temp.ctx_get('group3'))
    , jsonb_build_array(jsonb_build_object('action', 'locked', 'user_id', pg_temp.ctx_bigint('admin'), 'tenant_id', pg_temp.ctx_int('a')))
    , 'journal correct (locked)');

-- ============================================================================
-- a locked group takes no new members
-- ============================================================================
select pg_temp.expect_raises('select auth.create_user_group_member(''gt_test'', {admin}, ''gt-lock-mem'', {group3}, {member}, {a})'
    , '33013', 'locked group rejects a new member');

-- ============================================================================
-- unlock_user_group: permission and tenant checks, then sets is_assignable=true
-- ============================================================================
select pg_temp.expect_raises('select auth.unlock_user_group(''gt_test'', {reader}, ''gt-unlock-d'', {group3}, {a})'
    , '32001', 'unlock_user_group without groups.update_group');

-- backlog B-24: unlock_user_group checks groups.update_group while lock_user_group checks
-- groups.lock_group, so a user who may lock a group can't unlock it; unlock should need groups.lock_group
select pg_temp.expect_raises('select auth.unlock_user_group(''gt_test'', {locker}, ''gt-unlock-l'', {group3}, {a})'
    , '32001', 'unlock_user_group by a user holding only groups.lock_group (current: denied)');

select pg_temp.expect_raises('select auth.unlock_user_group(''gt_test'', {admin_b}, ''gt-unlock-e'', {group3}, {b})'
    , '33011', 'unlock_user_group on A''s group by the admin of B');

select pg_temp.expect_eq((select is_assignable from auth.user_group where user_group_id = pg_temp.ctx_int('group3'))
    , false, 'denied unlock calls left group3 locked');

select pg_temp.ctx_set('r', (select to_jsonb(r) from auth.unlock_user_group('gt_test', pg_temp.ctx_bigint('admin'), 'gt-unlock1', pg_temp.ctx_int('group3'), pg_temp.ctx_int('a')) r));

select pg_temp.expect_eq(
    jsonb_build_object('id', (pg_temp.ctx_jsonb('r') ->> '__user_group_id')::int, 'is_assignable', pg_temp.ctx_jsonb('r') -> '__is_assignable'
                     , 'stored', (select is_assignable from auth.user_group where user_group_id = pg_temp.ctx_int('group3')))
    , jsonb_build_object('id', pg_temp.ctx_int('group3'), 'is_assignable', true, 'stored', true)
    , 'group unlocked');

-- ============================================================================
-- unlock_user_group journals action=unlocked
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('action', j.data_payload ->> 'action', 'user_id', j.user_id, 'tenant_id', j.tenant_id))
     from public.journal j
     where j.event_id = 13002 and j.correlation_id = 'gt-unlock1' and j.keys ->> 'group' = pg_temp.ctx_get('group3'))
    , jsonb_build_array(jsonb_build_object('action', 'unlocked', 'user_id', pg_temp.ctx_bigint('admin'), 'tenant_id', pg_temp.ctx_int('a')))
    , 'journal correct (unlocked)');

-- ============================================================================
-- disable then lock preserves both states independently
-- ============================================================================
select auth.disable_user_group('gt_test', pg_temp.ctx_bigint('admin'), 'gt-combo1', pg_temp.ctx_int('group3'), pg_temp.ctx_int('a'));
select auth.lock_user_group('gt_test', pg_temp.ctx_bigint('admin'), 'gt-combo2', pg_temp.ctx_int('group3'), pg_temp.ctx_int('a'));

select pg_temp.expect_eq(
    (select jsonb_build_object('is_active', is_active, 'is_assignable', is_assignable)
     from auth.user_group where user_group_id = pg_temp.ctx_int('group3'))
    , jsonb_build_object('is_active', false, 'is_assignable', false), 'both disabled and locked');

-- enable restores is_active but keeps locked
select auth.enable_user_group('gt_test', pg_temp.ctx_bigint('admin'), 'gt-combo3', pg_temp.ctx_int('group3'), pg_temp.ctx_int('a'));

select pg_temp.expect_eq(
    (select jsonb_build_object('is_active', is_active, 'is_assignable', is_assignable)
     from auth.user_group where user_group_id = pg_temp.ctx_int('group3'))
    , jsonb_build_object('is_active', true, 'is_assignable', false), 'enabled but still locked');
