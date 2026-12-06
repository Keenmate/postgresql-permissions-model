-- each call stores its returned row in ctx 'r' in its own statement, so the journal case
-- after it does not depend on the check passing

-- ============================================================================
-- disable_user_group sets is_active=false
-- ============================================================================
select pg_temp.ctx_set('r', (select to_jsonb(r) from auth.disable_user_group('gt_test', 1, 'gt-dis1', pg_temp.ctx_int('group2')) r));

select pg_temp.expect_eq(jsonb_build_object('has_id', pg_temp.ctx_jsonb('r') ->> '__user_group_id' is not null
                                          , 'is_active', pg_temp.ctx_jsonb('r') -> '__is_active')
    , jsonb_build_object('has_id', true, 'is_active', false), 'group disabled');

-- ============================================================================
-- disable_user_group journals action=disabled
-- ============================================================================
select pg_temp.expect_eq(
    (select j.data_payload ->> 'action' from public.journal j
     where j.event_id = 13002 and j.created_by = 'gt_test' and j.correlation_id = 'gt-dis1'
     order by j.created_at desc limit 1)
    , 'disabled', 'journal correct (disabled)');

-- ============================================================================
-- enable_user_group sets is_active=true
-- ============================================================================
select pg_temp.ctx_set('r', (select to_jsonb(r) from auth.enable_user_group('gt_test', 1, 'gt-ena1', pg_temp.ctx_int('group2')) r));

select pg_temp.expect_eq(jsonb_build_object('has_id', pg_temp.ctx_jsonb('r') ->> '__user_group_id' is not null
                                          , 'is_active', pg_temp.ctx_jsonb('r') -> '__is_active')
    , jsonb_build_object('has_id', true, 'is_active', true), 'group enabled');

-- ============================================================================
-- enable_user_group journals action=enabled
-- ============================================================================
select pg_temp.expect_eq(
    (select j.data_payload ->> 'action' from public.journal j
     where j.event_id = 13002 and j.created_by = 'gt_test' and j.correlation_id = 'gt-ena1'
     order by j.created_at desc limit 1)
    , 'enabled', 'journal correct (enabled)');

-- ============================================================================
-- lock_user_group sets is_assignable=false
-- ============================================================================
select pg_temp.ctx_set('r', (select to_jsonb(r) from auth.lock_user_group('gt_test', 1, 'gt-lock1', pg_temp.ctx_int('group3')) r));

select pg_temp.expect_eq(jsonb_build_object('has_id', pg_temp.ctx_jsonb('r') ->> '__user_group_id' is not null
                                          , 'is_assignable', pg_temp.ctx_jsonb('r') -> '__is_assignable')
    , jsonb_build_object('has_id', true, 'is_assignable', false), 'group locked');

-- ============================================================================
-- lock_user_group journals action=locked
-- ============================================================================
select pg_temp.expect_eq(
    (select j.data_payload ->> 'action' from public.journal j
     where j.event_id = 13002 and j.created_by = 'gt_test' and j.correlation_id = 'gt-lock1'
     order by j.created_at desc limit 1)
    , 'locked', 'journal correct (locked)');

-- ============================================================================
-- unlock_user_group sets is_assignable=true
-- ============================================================================
select pg_temp.ctx_set('r', (select to_jsonb(r) from auth.unlock_user_group('gt_test', 1, 'gt-unlock1', pg_temp.ctx_int('group3')) r));

select pg_temp.expect_eq(jsonb_build_object('has_id', pg_temp.ctx_jsonb('r') ->> '__user_group_id' is not null
                                          , 'is_assignable', pg_temp.ctx_jsonb('r') -> '__is_assignable')
    , jsonb_build_object('has_id', true, 'is_assignable', true), 'group unlocked');

-- ============================================================================
-- unlock_user_group journals action=unlocked
-- ============================================================================
select pg_temp.expect_eq(
    (select j.data_payload ->> 'action' from public.journal j
     where j.event_id = 13002 and j.created_by = 'gt_test' and j.correlation_id = 'gt-unlock1'
     order by j.created_at desc limit 1)
    , 'unlocked', 'journal correct (unlocked)');

-- ============================================================================
-- disable then lock preserves both states independently
-- ============================================================================
select auth.disable_user_group('gt_test', 1, 'gt-combo1', pg_temp.ctx_int('group3'));
select auth.lock_user_group('gt_test', 1, 'gt-combo2', pg_temp.ctx_int('group3'));

select pg_temp.expect_eq(
    (select jsonb_build_object('is_active', is_active, 'is_assignable', is_assignable)
     from auth.user_group where user_group_id = pg_temp.ctx_int('group3'))
    , jsonb_build_object('is_active', false, 'is_assignable', false), 'both disabled and locked');

-- enable restores is_active but keeps locked
select auth.enable_user_group('gt_test', 1, 'gt-combo3', pg_temp.ctx_int('group3'));

select pg_temp.expect_eq(
    (select jsonb_build_object('is_active', is_active, 'is_assignable', is_assignable)
     from auth.user_group where user_group_id = pg_temp.ctx_int('group3'))
    , jsonb_build_object('is_active', true, 'is_assignable', false), 'enabled but still locked');
