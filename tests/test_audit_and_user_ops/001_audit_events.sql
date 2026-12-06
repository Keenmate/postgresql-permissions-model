-- ============================================================================
-- auth.create_user_event stores an event in auth.user_event
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('ev1', (select e.___user_event_id
        from auth.create_user_event('audit_test', pg_temp.ctx_bigint('auditor'), 'aud-create', 'user_login', pg_temp.ctx_bigint('user')
            , '{"ip": "10.0.0.1", "user_agent": "TestAgent"}'::jsonb, '{"detail": "password_auth"}'::jsonb) e));
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('type', ue.event_type_code, 'corr', ue.correlation_id
                             , 'requester', ue.requester_user_id, 'target', ue.target_user_id)
     from auth.user_event ue where ue.user_event_id = pg_temp.ctx_bigint('ev1'))
    , jsonb_build_object('type', 'user_login', 'corr', 'aud-create'
                       , 'requester', pg_temp.ctx_bigint('auditor'), 'target', pg_temp.ctx_bigint('user'))
    , 'event stored with type, correlation id, requester and target');

select pg_temp.expect_eq(
    (select jsonb_build_object('context', ue.request_context, 'data', ue.event_data)
     from auth.user_event ue where ue.user_event_id = pg_temp.ctx_bigint('ev1'))
    , '{"context": {"ip": "10.0.0.1", "user_agent": "TestAgent"}, "data": {"detail": "password_auth"}}'::jsonb
    , 'request_context and event_data stored');

-- an event about someone else needs authentication.create_auth_event in tenant 1 (B-12, v2.27)
select pg_temp.expect_raises('select * from auth.create_user_event(''t'', {nobody}, ''aud-forged'', ''user_login'', {other})'
    , '32001', 'a user without permission cannot write an event for another user');

select pg_temp.expect_ok('select * from auth.create_user_event(''t'', {nobody}, ''aud-self'', ''user_logout'', {nobody})'
    , 'a user writes an event about itself without the permission');

-- ============================================================================
-- auth.get_user_audit_trail: read_all_user_events in tenant 1, read_user_events in a tenant
-- ============================================================================
select auth.create_user_event('audit_test', pg_temp.ctx_bigint('auditor'), 'aud-trail', 'user_login', pg_temp.ctx_bigint('user'));
select auth.create_user_event('audit_test', pg_temp.ctx_bigint('auditor'), 'aud-trail', 'user_logout', pg_temp.ctx_bigint('user'));

-- the user's events so far: aud-create + 2 x aud-trail, plus the journal entry of the tenant-A grant in setup
select pg_temp.expect_eq(
    (select jsonb_build_object('rows', count(*), 'total', max(r.__total_items)
                             , 'trail', string_agg(r.__event_type_code, ',' order by r.__event_type_code)
                                            filter (where r.__correlation_id = 'aud-trail')
                             , 'sources', string_agg(distinct r.__source, ','))
     from auth.get_user_audit_trail(pg_temp.ctx_bigint('auditor'), 'aud-trail-read'
         , jsonb_build_object('target_user_id', pg_temp.ctx_bigint('user')), 1, 50) r)
    , '{"rows": 4, "total": 4, "trail": "user_login,user_logout", "sources": "journal,user_event"}'::jsonb
    , 'audit trail returns the user''s three events and one journal entry');

select pg_temp.expect_raises('select * from auth.get_user_audit_trail({nobody}, ''aud-trail-n'', ''{"target_user_id": {user}}''::jsonb)'
    , '32001', 'a user without permission cannot read an audit trail');

select pg_temp.expect_raises('select * from auth.get_user_audit_trail({auditor_b}, ''aud-trail-b1'', ''{"target_user_id": {user}}''::jsonb)'
    , '32001', 'tenant-B auditor cannot read the audit trail across tenants from tenant 1');

-- backlog B-11: the user_event part of get_user_audit_trail is not filtered by tenant (user_event has no
-- tenant), so a tenant-B auditor reads the events of a user who is not a member of B
select pg_temp.known_issue('B-11', $q$
select pg_temp.expect_count('select * from auth.get_user_audit_trail({auditor_b}, ''aud-trail-b2'', ''{"target_user_id": {user}}''::jsonb, 1, 50, {b})'
    , 0, 'tenant-B auditor reads no audit trail of a tenant-A user')
$q$, 'tenant-B auditor reads no audit trail of a tenant-A user');

-- ============================================================================
-- auth.get_security_events
-- ============================================================================
select auth.create_user_event('audit_test', pg_temp.ctx_bigint('auditor'), 'aud-sec', 'user_login_failed', pg_temp.ctx_bigint('user')
    , '{"ip": "192.168.1.1"}'::jsonb);
select auth.create_user_event('audit_test', pg_temp.ctx_bigint('auditor'), 'aud-sec', 'user_login', pg_temp.ctx_bigint('user'));

select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('type', r.__event_type_code, 'target', r.__target_user_id
                                       , 'requester', r.__requester_user_id, 'ip', r.__request_context ->> 'ip'))
     from auth.get_security_events(pg_temp.ctx_bigint('auditor'), 'aud-sec-read', null, 1, 100) r
     where r.__correlation_id = 'aud-sec')
    , jsonb_build_array(jsonb_build_object('type', 'user_login_failed', 'target', pg_temp.ctx_bigint('user')
                                         , 'requester', pg_temp.ctx_bigint('auditor'), 'ip', '192.168.1.1'))
    , 'security events return the failed login, not the plain login');

select pg_temp.expect_raises('select * from auth.get_security_events({nobody}, ''aud-sec-n'')'
    , '32001', 'a user without permission cannot read security events');

-- backlog B-11: the user_event part of get_security_events is not filtered by tenant, so a tenant-B
-- auditor sees every tenant's failed logins
select pg_temp.known_issue('B-11', $q$
select pg_temp.expect_eq(
    (select count(*) from auth.get_security_events(pg_temp.ctx_bigint('auditor_b'), 'aud-sec-b', null, 1, 100, pg_temp.ctx_int('b')) r
     where r.__correlation_id = 'aud-sec')
    , 0::bigint, 'tenant-B auditor sees no failed login of a tenant-A user')
$q$, 'tenant-B auditor sees no failed login of a tenant-A user');

-- ============================================================================
-- auth.search_user_events filters by event_type_code
-- ============================================================================
select auth.create_user_event('audit_test', pg_temp.ctx_bigint('auditor'), 'aud-search', 'user_login', pg_temp.ctx_bigint('user'));
select auth.create_user_event('audit_test', pg_temp.ctx_bigint('auditor'), 'aud-search', 'user_locked', pg_temp.ctx_bigint('user'));

select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('type', r.__event_type_code, 'target', r.__target_user_id
                                       , 'requester', r.__requester_user_id, 'total', r.__total_items))
     from auth.search_user_events(pg_temp.ctx_bigint('auditor'), 'aud-search-read'
         , jsonb_build_object('event_type_code', 'user_locked', 'correlation_id', 'aud-search'), 1, 50) r)
    , jsonb_build_array(jsonb_build_object('type', 'user_locked', 'target', pg_temp.ctx_bigint('user')
                                         , 'requester', pg_temp.ctx_bigint('auditor'), 'total', 1))
    , 'search_user_events returns exactly the user_locked event');

select pg_temp.expect_raises('select * from auth.search_user_events({nobody}, ''aud-search-n'')'
    , '32001', 'a user without permission cannot search user events');

-- backlog B-11: search_user_events resolves the tenant but never filters by it, so a tenant-B auditor
-- finds every tenant's events
select pg_temp.known_issue('B-11', $q$
select pg_temp.expect_count('select * from auth.search_user_events({auditor_b}, ''aud-search-b'', ''{"correlation_id": "aud-search"}''::jsonb, 1, 50, {b})'
    , 0, 'tenant-B auditor finds no events of a tenant-A user')
$q$, 'tenant-B auditor finds no events of a tenant-A user');
