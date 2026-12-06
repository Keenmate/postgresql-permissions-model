-- every call runs as svc (the three token permissions in tenant 1). Tokens a later case needs are
-- created in their own statement and stored in ctx, so a failing check does not take them down.
-- now() is the transaction start, so expiry times compare exactly.

-- ============================================================================
-- create_token: returned row, stored row, default expiry of the type, journal 15001
-- ============================================================================
select pg_temp.ctx_set('r', (select to_jsonb(ct)
                             from auth.create_token('tok_test', pg_temp.ctx_bigint('svc'), 'tok-test-01', pg_temp.ctx_bigint('target')
                                 , 'tok_test_oid', null, 'password_reset', 'email', 'test_token_value_001') ct));
select pg_temp.ctx_set('token_id', pg_temp.ctx_jsonb('r') ->> '___token_id');
select pg_temp.ctx_set('token_uid', pg_temp.ctx_jsonb('r') ->> '___token_uid');

select pg_temp.expect_eq(
    (select jsonb_build_object('uid', t.uid, 'expires_at', t.expires_at, 'state', t.token_state_code, 'type', t.token_type_code
                             , 'channel', t.token_channel_code, 'user_id', t.user_id, 'user_oid', t.user_oid, 'token', t.token
                             , 'used_at', t.used_at, 'created_by', t.created_by)
     from auth.token t
     where t.token_id = pg_temp.ctx_bigint('token_id'))
    , jsonb_build_object('uid', pg_temp.ctx_get('token_uid')
                       , 'expires_at', (pg_temp.ctx_jsonb('r') ->> '___expires_at')::timestamptz
                       , 'state', 'valid', 'type', 'password_reset', 'channel', 'email'
                       , 'user_id', pg_temp.ctx_bigint('target'), 'user_oid', 'tok_test_oid', 'token', 'test_token_value_001'
                       , 'used_at', null, 'created_by', 'tok_test')
    , 'token stored as returned, state valid');

select pg_temp.expect_eq((pg_temp.ctx_jsonb('r') ->> '___expires_at')::timestamptz
    , now() + make_interval(secs => (select default_expiration_in_seconds from const.token_type where code = 'password_reset'))
    , 'expires_at = now() + default expiration of password_reset');

select pg_temp.expect_eq(
    (select jsonb_build_object('user_id', j.user_id, 'keys', j.keys, 'data', j.data_payload)
     from public.journal j
     where j.event_id = 15001
       and j.correlation_id = 'tok-test-01')
    , jsonb_build_object('user_id', pg_temp.ctx_bigint('svc'), 'keys', jsonb_build_object('token', pg_temp.ctx_bigint('token_id'))
                       , 'data', jsonb_build_object('username', 'fx_target', 'token_type', 'password_reset'
                                                  , 'token_uid', pg_temp.ctx_get('token_uid')))
    , 'create_token journaled 15001');

-- ============================================================================
-- validate_token: returned row and journal 15002 (action validated)
-- ============================================================================
select pg_temp.expect_eq(
    (select to_jsonb(vt)
     from auth.validate_token('tok_test', pg_temp.ctx_bigint('svc'), 'tok-test-03', pg_temp.ctx_bigint('target')
         , pg_temp.ctx_get('token_uid'), 'test_token_value_001', 'password_reset', '{"ip": "127.0.0.1"}'::jsonb, false) vt)
    , jsonb_build_object('___token_id', pg_temp.ctx_bigint('token_id'), '___token_uid', pg_temp.ctx_get('token_uid')
                       , '___token_state_code', 'valid', '___used_at', null, '___user_id', pg_temp.ctx_bigint('target')
                       , '___user_oid', 'tok_test_oid', '___token_data', null)
    , 'token validated');

select pg_temp.expect_eq(
    (select jsonb_build_object('keys', j.keys, 'data', j.data_payload, 'request_context', j.request_context)
     from public.journal j
     where j.event_id = 15002
       and j.correlation_id = 'tok-test-03')
    , jsonb_build_object('keys', jsonb_build_object('token', pg_temp.ctx_bigint('token_id'))
                       , 'data', jsonb_build_object('username', 'fx_target', 'token_type', 'password_reset'
                                                  , 'token_uid', pg_temp.ctx_get('token_uid'), 'action', 'validated')
                       , 'request_context', '{"ip": "127.0.0.1"}'::jsonb)
    , 'validate_token journaled 15002 with action validated');

-- ============================================================================
-- set_token_as_used marks the token
-- ============================================================================
select pg_temp.ctx_set('r', (select to_jsonb(st)
                             from auth.set_token_as_used('tok_test', pg_temp.ctx_bigint('svc'), 'tok-test-04'
                                 , pg_temp.ctx_get('token_uid'), 'test_token_value_001', 'password_reset'
                                 , '{"ip": "127.0.0.1"}'::jsonb) st));

select pg_temp.expect_eq(pg_temp.ctx_jsonb('r')
    , jsonb_build_object('__token_id', pg_temp.ctx_bigint('token_id'), '__token_uid', pg_temp.ctx_get('token_uid')
                       , '__token_state_code', 'used', '__used_at', now(), '__user_id', pg_temp.ctx_bigint('target')
                       , '__user_oid', 'tok_test_oid', '__token_data', null)
    , 'token marked as used');

select pg_temp.expect_eq(
    (select jsonb_build_object('keys', j.keys, 'data', j.data_payload)
     from public.journal j
     where j.event_id = 15002
       and j.correlation_id = 'tok-test-04')
    , jsonb_build_object('keys', jsonb_build_object('token', pg_temp.ctx_bigint('token_id'))
                       , 'data', jsonb_build_object('username', 'fx_target', 'token_type', 'password_reset'
                                                  , 'token_uid', pg_temp.ctx_get('token_uid')))
    , 'set_token_as_used journaled 15002');

select pg_temp.expect_raises('select auth.validate_token(''tok_test'', {svc}, ''tok-test-05'', {target}, ''{token_uid}'', ''test_token_value_001''
        , ''password_reset'', ''{"ip": "127.0.0.1"}''::jsonb, false)'
    , '30002', 'used token fails validation');

-- backlog B-38: set_token_as_used / set_token_as_failed update by uid + token without a state filter
-- (025_functions_auth_token.sql:122, :201), so a used token is flipped to validation_failed
select pg_temp.known_issue('B-38', $q$
    do $d$
    begin
        perform auth.set_token_as_failed('tok_test', pg_temp.ctx_bigint('svc'), 'tok-test-05b', pg_temp.ctx_get('token_uid')
            , 'test_token_value_001', 'password_reset', null);
        perform pg_temp.expect_eq((select token_state_code from auth.token where token_id = pg_temp.ctx_bigint('token_id'))
            , 'used', 'set_token_as_failed leaves a used token used');
    end $d$
$q$, 'failing an already used token');

-- ============================================================================
-- create_token with a custom expiration and token_data
-- ============================================================================
select pg_temp.expect_eq(
    (select ct.___expires_at
     from auth.create_token('tok_test', pg_temp.ctx_bigint('svc'), 'tok-test-06', pg_temp.ctx_bigint('target'), 'tok_test_oid', null
         , 'email_verification', 'email', 'test_token_value_006', now() + interval '7 days') ct)
    , now() + interval '7 days'
    , 'custom expiration returned');

select pg_temp.ctx_set('token_id_7', (select ct.___token_id
                                      from auth.create_token('tok_test', pg_temp.ctx_bigint('svc'), 'tok-test-07'
                                          , pg_temp.ctx_bigint('target'), 'tok_test_oid', null, 'email_verification', 'email'
                                          , 'test_token_value_007', null
                                          , '{"redirect_url": "https://example.com/verify", "extra": 42}'::jsonb) ct));

select pg_temp.expect_eq((select token_data from auth.token where token_id = pg_temp.ctx_bigint('token_id_7'))
    , '{"redirect_url": "https://example.com/verify", "extra": 42}'::jsonb
    , 'token_data stored');

-- ============================================================================
-- create_token invalidates earlier valid tokens of the same type for the same user
-- ============================================================================
select pg_temp.ctx_set('token_id_8a', (select ct.___token_id
                                       from auth.create_token('tok_test', pg_temp.ctx_bigint('svc'), 'tok-test-08a'
                                           , pg_temp.ctx_bigint('target'), 'tok_test_oid', null, 'invite', 'email'
                                           , 'test_token_value_008a') ct));

select pg_temp.expect_eq((select token_state_code from auth.token where token_id = pg_temp.ctx_bigint('token_id_8a'))
    , 'valid', 'first invite token valid');

select pg_temp.ctx_set('token_id_8b', (select ct.___token_id
                                       from auth.create_token('tok_test', pg_temp.ctx_bigint('svc'), 'tok-test-08b'
                                           , pg_temp.ctx_bigint('target'), 'tok_test_oid', null, 'invite', 'email'
                                           , 'test_token_value_008b') ct));

select pg_temp.expect_eq(
    jsonb_build_object('first', (select token_state_code from auth.token where token_id = pg_temp.ctx_bigint('token_id_8a'))
                     , 'second', (select token_state_code from auth.token where token_id = pg_temp.ctx_bigint('token_id_8b'))
                     , 'other_type', (select token_state_code from auth.token where token_id = pg_temp.ctx_bigint('token_id_7')))
    , jsonb_build_object('first', 'invalid', 'second', 'valid', 'other_type', 'valid')
    , 'second invite token invalidated the first, other types untouched');

-- G-11 (open question, not a bug yet): the same token value for the same target user goes through,
-- because the earlier token is invalidated before the duplicate check
select pg_temp.ctx_set('token_id_8c', (select ct.___token_id
                                       from auth.create_token('tok_test', pg_temp.ctx_bigint('svc'), 'tok-test-08c'
                                           , pg_temp.ctx_bigint('target'), 'tok_test_oid', null, 'invite', 'email'
                                           , 'test_token_value_008b') ct));

select pg_temp.expect_eq(
    (select jsonb_agg(jsonb_build_object('id', token_id, 'state', token_state_code) order by token_id)
     from auth.token
     where token = 'test_token_value_008b')
    , jsonb_build_array(jsonb_build_object('id', pg_temp.ctx_bigint('token_id_8b'), 'state', 'invalid')
                      , jsonb_build_object('id', pg_temp.ctx_bigint('token_id_8c'), 'state', 'valid'))
    , 'same token value for the same user creates a second token, the first is invalidated');

-- ============================================================================
-- validate_token failures
-- ============================================================================
select pg_temp.expect_raises('select auth.validate_token(''tok_test'', {svc}, ''tok-test-09'', {target}, ''nonexistent_uid'', ''nonexistent_token''
        , ''password_reset'', ''{"ip": "127.0.0.1"}''::jsonb, false)'
    , '30005', 'non-existent token fails validation');

select pg_temp.ctx_set('token_uid_13', (select ct.___token_uid
                                        from auth.create_token('tok_test', pg_temp.ctx_bigint('svc'), 'tok-test-13a'
                                            , pg_temp.ctx_bigint('target'), 'tok_test_oid', null, 'password_reset', 'email'
                                            , 'test_token_value_013') ct));

select pg_temp.expect_raises('select auth.validate_token(''tok_test'', {svc}, ''tok-test-13b'', {other}, ''{token_uid_13}'', ''test_token_value_013''
        , ''password_reset'', ''{"ip": "127.0.0.1"}''::jsonb, false)'
    , '30003', 'token of another user fails validation');

-- ============================================================================
-- validate_token with _set_as_used = true marks the token as used
-- ============================================================================
select pg_temp.ctx_set('r', (select to_jsonb(ct)
                             from auth.create_token('tok_test', pg_temp.ctx_bigint('svc'), 'tok-test-10a', pg_temp.ctx_bigint('target')
                                 , 'tok_test_oid', null, 'password_reset', 'email', 'test_token_value_010') ct));

select pg_temp.ctx_set('v', (select to_jsonb(vt)
                             from auth.validate_token('tok_test', pg_temp.ctx_bigint('svc'), 'tok-test-10b', pg_temp.ctx_bigint('target')
                                 , pg_temp.ctx_jsonb('r') ->> '___token_uid', 'test_token_value_010', 'password_reset'
                                 , '{"ip": "127.0.0.1"}'::jsonb, true) vt));

select pg_temp.expect_eq(
    jsonb_build_object('id', (pg_temp.ctx_jsonb('v') ->> '___token_id')::bigint, 'state', pg_temp.ctx_jsonb('v') ->> '___token_state_code'
                     , 'used_at', (pg_temp.ctx_jsonb('v') ->> '___used_at')::timestamptz
                     , 'db', (select token_state_code from auth.token where token_id = (pg_temp.ctx_jsonb('r') ->> '___token_id')::bigint))
    , jsonb_build_object('id', (pg_temp.ctx_jsonb('r') ->> '___token_id')::bigint, 'state', 'used', 'used_at', now(), 'db', 'used')
    , 'validate_token with set_as_used = true returns and stores used');

-- ============================================================================
-- set_token_as_failed marks the token with validation_failed, journal 15004
-- ============================================================================
select pg_temp.ctx_set('r', (select to_jsonb(ct)
                             from auth.create_token('tok_test', pg_temp.ctx_bigint('svc'), 'tok-test-11a', pg_temp.ctx_bigint('target')
                                 , 'tok_test_oid', null, 'password_reset', 'email', 'test_token_value_011') ct));

select pg_temp.expect_eq(
    (select jsonb_build_object('id', st.__token_id, 'state', st.__token_state_code, 'used_at', st.__used_at, 'user_id', st.__user_id)
     from auth.set_token_as_failed('tok_test', pg_temp.ctx_bigint('svc'), 'tok-test-11b', pg_temp.ctx_jsonb('r') ->> '___token_uid'
         , 'test_token_value_011', 'password_reset', '{"ip": "127.0.0.1", "reason": "wrong code"}'::jsonb) st)
    , jsonb_build_object('id', (pg_temp.ctx_jsonb('r') ->> '___token_id')::bigint, 'state', 'validation_failed', 'used_at', now()
                       , 'user_id', pg_temp.ctx_bigint('target'))
    , 'token marked as failed');

select pg_temp.expect_eq(
    (select jsonb_build_object('keys', j.keys, 'token_uid', j.data_payload ->> 'token_uid', 'reason', j.data_payload ->> 'reason')
     from public.journal j
     where j.event_id = 15004
       and j.correlation_id = 'tok-test-11b')
    , jsonb_build_object('keys', jsonb_build_object('token', (pg_temp.ctx_jsonb('r') ->> '___token_id')::bigint)
                       , 'token_uid', pg_temp.ctx_jsonb('r') ->> '___token_uid', 'reason', 'validation_failed')
    , 'set_token_as_failed journaled 15004');

-- backlog B-37: set_token_as_failed journals the caller's user id as 'username' (025_functions_auth_token.sql:217);
-- the other token events carry the target's username
select pg_temp.known_issue('B-37', $q$
    select pg_temp.expect_eq(
        (select j.data_payload ->> 'username' from public.journal j where j.event_id = 15004 and j.correlation_id = 'tok-test-11b')
        , 'fx_target', '15004 names the token owner')
$q$, 'failed token journal username');

-- ============================================================================
-- duplicate valid token value without a target user raises 30004
-- ============================================================================
select auth.create_token('tok_test', pg_temp.ctx_bigint('svc'), 'tok-test-14a', null, 'tok_test_oid_dup', null
    , 'email_verification', 'email', 'test_token_value_014_dup');

select pg_temp.expect_raises('select auth.create_token(''tok_test'', {svc}, ''tok-test-14b'', null, ''tok_test_oid_dup2'', null
        , ''email_verification'', ''email'', ''test_token_value_014_dup'')'
    , '30004', 'duplicate token value raises 30004');

-- ============================================================================
-- *_by_token variants work without the uid
-- ============================================================================
select pg_temp.ctx_set('r', (select to_jsonb(ct)
                             from auth.create_token('tok_test', pg_temp.ctx_bigint('svc'), 'tok-test-15a', pg_temp.ctx_bigint('target')
                                 , 'tok_test_oid', null, 'password_reset', 'email', 'test_token_value_015') ct));

select pg_temp.expect_eq(
    (select jsonb_build_object('id', st.__token_id, 'state', st.__token_state_code, 'uid', st.__token_uid)
     from auth.set_token_as_used_by_token('tok_test', pg_temp.ctx_bigint('svc'), 'tok-test-15b', 'test_token_value_015'
         , 'password_reset', '{"ip": "127.0.0.1"}'::jsonb) st)
    , jsonb_build_object('id', (pg_temp.ctx_jsonb('r') ->> '___token_id')::bigint, 'state', 'used'
                       , 'uid', pg_temp.ctx_jsonb('r') ->> '___token_uid')
    , 'set_token_as_used_by_token');

select pg_temp.ctx_set('r', (select to_jsonb(ct)
                             from auth.create_token('tok_test', pg_temp.ctx_bigint('svc'), 'tok-test-16a', pg_temp.ctx_bigint('target')
                                 , 'tok_test_oid', null, 'email_verification', 'email', 'test_token_value_016') ct));

select pg_temp.ctx_set('v', (select to_jsonb(st)
                             from auth.set_token_as_failed_by_token('tok_test', pg_temp.ctx_bigint('svc'), 'tok-test-16b'
                                 , 'test_token_value_016', 'email_verification', '{"ip": "127.0.0.1"}'::jsonb) st));

select pg_temp.expect_eq(
    jsonb_build_object('id', (pg_temp.ctx_jsonb('v') ->> '__token_id')::bigint, 'state', pg_temp.ctx_jsonb('v') ->> '__token_state_code'
                     , 'uid', pg_temp.ctx_jsonb('v') ->> '__token_uid'
                     , 'db', (select token_state_code from auth.token where token_id = (pg_temp.ctx_jsonb('r') ->> '___token_id')::bigint))
    , jsonb_build_object('id', (pg_temp.ctx_jsonb('r') ->> '___token_id')::bigint, 'state', 'validation_failed'
                       , 'uid', pg_temp.ctx_jsonb('r') ->> '___token_uid', 'db', 'validation_failed')
    , 'set_token_as_failed_by_token');
