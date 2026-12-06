-- tokens created in a do block are stored in ctx in their own statement, so a failing check
-- does not roll back the state the next cases build on

-- ============================================================================
-- create_token returns valid token_id, uid, and expires_at
-- ============================================================================
do $$
declare
    __r jsonb;
begin
    select to_jsonb(ct)
    from auth.create_token('tok_test', pg_temp.ctx_bigint('admin'), 'tok-test-01', pg_temp.ctx_bigint('target'), 'tok_test_oid', null
        , 'password_reset', 'email', 'test_token_value_001') ct
    into __r;

    perform pg_temp.ctx_set('r', __r);
    perform pg_temp.ctx_set('token_id', __r ->> '___token_id');
    perform pg_temp.ctx_set('token_uid', __r ->> '___token_uid');
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('has_uid', coalesce(length(pg_temp.ctx_jsonb('r') ->> '___token_uid'), 0) > 0
                             , 'has_expires_at', pg_temp.ctx_jsonb('r') ->> '___expires_at' is not null
                             , 'state', t.token_state_code, 'type', t.token_type_code, 'channel', t.token_channel_code
                             , 'user_id', t.user_id)
     from auth.token t
     where t.token_id = pg_temp.ctx_bigint('token_id'))
    , jsonb_build_object('has_uid', true, 'has_expires_at', true, 'state', 'valid', 'type', 'password_reset', 'channel', 'email'
                       , 'user_id', pg_temp.ctx_bigint('target'))
    , 'token created');

-- ============================================================================
-- create_token journals event 15001
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('token', (j.keys ->> 'token')::bigint, 'token_type', j.data_payload ->> 'token_type')
     from public.journal j
     where j.event_id = 15001
       and j.created_by = 'tok_test'
       and j.correlation_id = 'tok-test-01'
     order by j.created_at desc
     limit 1)
    , jsonb_build_object('token', pg_temp.ctx_bigint('token_id'), 'token_type', 'password_reset')
    , 'journal entry found');

-- ============================================================================
-- validate_token succeeds for valid token
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('has_id', vt.___token_id is not null, 'state', vt.___token_state_code, 'user_id', vt.___user_id)
     from auth.validate_token('tok_test', pg_temp.ctx_bigint('admin'), 'tok-test-03', pg_temp.ctx_bigint('target')
         , pg_temp.ctx_get('token_uid'), 'test_token_value_001', 'password_reset', '{"ip": "127.0.0.1"}'::jsonb, false) vt)
    , jsonb_build_object('has_id', true, 'state', 'valid', 'user_id', pg_temp.ctx_bigint('target'))
    , 'token validated');

-- ============================================================================
-- set_token_as_used marks token and returns correct state
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('r', (select to_jsonb(st)
                                  from auth.set_token_as_used('tok_test', pg_temp.ctx_bigint('admin'), 'tok-test-04'
                                      , pg_temp.ctx_get('token_uid'), 'test_token_value_001', 'password_reset'
                                      , '{"ip": "127.0.0.1"}'::jsonb) st));
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('has_id', pg_temp.ctx_jsonb('r') ->> '__token_id' is not null
                     , 'state', pg_temp.ctx_jsonb('r') ->> '__token_state_code'
                     , 'has_used_at', pg_temp.ctx_jsonb('r') ->> '__used_at' is not null)
    , jsonb_build_object('has_id', true, 'state', 'used', 'has_used_at', true)
    , 'token marked as used');

-- ============================================================================
-- validate_token fails for already-used token
-- ============================================================================
select pg_temp.expect_raises('select auth.validate_token(''tok_test'', {admin}, ''tok-test-05'', {target}, ''{token_uid}'', ''test_token_value_001''
        , ''password_reset'', ''{"ip": "127.0.0.1"}''::jsonb, false)'
    , '30002', 'validate_token correctly raised error for used token');

-- ============================================================================
-- create_token with custom expiration sets correct expires_at (1 second tolerance)
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('has_id', ct.___token_id is not null
                             , 'expires_in_7_days', abs(extract(epoch from ct.___expires_at - (now() + interval '7 days'))) <= 1)
     from auth.create_token('tok_test', pg_temp.ctx_bigint('admin'), 'tok-test-06', pg_temp.ctx_bigint('target'), 'tok_test_oid', null
         , 'email_verification', 'email', 'test_token_value_006', now() + interval '7 days') ct)
    , jsonb_build_object('has_id', true, 'expires_in_7_days', true)
    , 'custom expiration set');

-- ============================================================================
-- create_token with token_data stores jsonb payload
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('token_id_7', (select ct.___token_id
                                           from auth.create_token('tok_test', pg_temp.ctx_bigint('admin'), 'tok-test-07'
                                               , pg_temp.ctx_bigint('target'), 'tok_test_oid', null, 'email_verification', 'email'
                                               , 'test_token_value_007', null
                                               , '{"redirect_url": "https://example.com/verify", "extra": 42}'::jsonb) ct));
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('redirect_url', token_data ->> 'redirect_url', 'extra', (token_data ->> 'extra')::int)
     from auth.token
     where token_id = pg_temp.ctx_bigint('token_id_7'))
    , jsonb_build_object('redirect_url', 'https://example.com/verify', 'extra', 42)
    , 'token_data stored correctly');

-- ============================================================================
-- create_token invalidates previous valid tokens of same type for same user
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('token_id_8a', (select ct.___token_id
                                            from auth.create_token('tok_test', pg_temp.ctx_bigint('admin'), 'tok-test-08a'
                                                , pg_temp.ctx_bigint('target'), 'tok_test_oid', null, 'invite', 'email'
                                                , 'test_token_value_008a') ct));
    perform pg_temp.ctx_set('state_8a_before', (select token_state_code from auth.token where token_id = pg_temp.ctx_bigint('token_id_8a')));
    perform pg_temp.ctx_set('token_id_8b', (select ct.___token_id
                                            from auth.create_token('tok_test', pg_temp.ctx_bigint('admin'), 'tok-test-08b'
                                                , pg_temp.ctx_bigint('target'), 'tok_test_oid', null, 'invite', 'email'
                                                , 'test_token_value_008b') ct));
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('first_before', pg_temp.ctx_get('state_8a_before')
                     , 'first_after', (select token_state_code from auth.token where token_id = pg_temp.ctx_bigint('token_id_8a'))
                     , 'second', (select token_state_code from auth.token where token_id = pg_temp.ctx_bigint('token_id_8b')))
    , jsonb_build_object('first_before', 'valid', 'first_after', 'invalid', 'second', 'valid')
    , 'previous token invalidated');

-- ============================================================================
-- validate_token fails for non-existent token
-- ============================================================================
select pg_temp.expect_raises('select auth.validate_token(''tok_test'', {admin}, ''tok-test-09'', {target}, ''nonexistent_uid'', ''nonexistent_token''
        , ''password_reset'', ''{"ip": "127.0.0.1"}''::jsonb, false)'
    , '30005', 'validate_token correctly raised error for non-existent token');

-- ============================================================================
-- validate_token with _set_as_used=true marks token as used
-- ============================================================================
do $$
declare
    __token_id  bigint;
    __token_uid text;
begin
    select ct.___token_id, ct.___token_uid
    from auth.create_token('tok_test', pg_temp.ctx_bigint('admin'), 'tok-test-10a', pg_temp.ctx_bigint('target'), 'tok_test_oid', null
        , 'password_reset', 'email', 'test_token_value_010') ct
    into __token_id, __token_uid;

    perform pg_temp.ctx_set('token_id_10', __token_id);
    perform pg_temp.ctx_set('state_10', (select vt.___token_state_code
                                         from auth.validate_token('tok_test', pg_temp.ctx_bigint('admin'), 'tok-test-10b'
                                             , pg_temp.ctx_bigint('target'), __token_uid, 'test_token_value_010', 'password_reset'
                                             , '{"ip": "127.0.0.1"}'::jsonb, true) vt));
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('returned', pg_temp.ctx_get('state_10')
                     , 'db', (select token_state_code from auth.token where token_id = pg_temp.ctx_bigint('token_id_10')))
    , jsonb_build_object('returned', 'used', 'db', 'used')
    , 'validate_token with set_as_used=true works');

-- ============================================================================
-- set_token_as_failed marks token with validation_failed state
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('token_uid_11', (select ct.___token_uid
                                             from auth.create_token('tok_test', pg_temp.ctx_bigint('admin'), 'tok-test-11a'
                                                 , pg_temp.ctx_bigint('target'), 'tok_test_oid', null, 'password_reset', 'email'
                                                 , 'test_token_value_011') ct));
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('state', st.__token_state_code, 'has_used_at', st.__used_at is not null)
     from auth.set_token_as_failed('tok_test', pg_temp.ctx_bigint('admin'), 'tok-test-11b', pg_temp.ctx_get('token_uid_11')
         , 'test_token_value_011', 'password_reset', '{"ip": "127.0.0.1", "reason": "wrong code"}'::jsonb) st)
    , jsonb_build_object('state', 'validation_failed', 'has_used_at', true)
    , 'token marked as failed');

-- ============================================================================
-- expired token fails validation
-- ============================================================================
do $$
declare
    __token_id  bigint;
    __token_uid text;
begin
    select ct.___token_id, ct.___token_uid
    from auth.create_token('tok_test', pg_temp.ctx_bigint('admin'), 'tok-test-12a', pg_temp.ctx_bigint('target'), 'tok_test_oid', null
        , 'password_reset', 'email', 'test_token_value_012', now() + interval '1 hour') ct
    into __token_id, __token_uid;

    -- simulate expiration
    update auth.token
    set expires_at       = now() - interval '1 hour'
      , token_state_code = 'expired'
      , updated_by       = 'tok_test'
    where token_id = __token_id;

    perform pg_temp.ctx_set('token_uid_12', __token_uid);
end $$;

select pg_temp.expect_raises('select auth.validate_token(''tok_test'', {admin}, ''tok-test-12b'', {target}, ''{token_uid_12}'', ''test_token_value_012''
        , ''password_reset'', ''{"ip": "127.0.0.1"}''::jsonb, false)'
    , '30002', 'validate_token correctly raised error for expired token');

-- ============================================================================
-- validate_token with wrong user raises error
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('token_uid_13', (select ct.___token_uid
                                             from auth.create_token('tok_test', pg_temp.ctx_bigint('admin'), 'tok-test-13a'
                                                 , pg_temp.ctx_bigint('target'), 'tok_test_oid', null, 'password_reset', 'email'
                                                 , 'test_token_value_013') ct));
end $$;

-- admin_id as target instead of target_id
select pg_temp.expect_raises('select auth.validate_token(''tok_test'', {admin}, ''tok-test-13b'', {admin}, ''{token_uid_13}'', ''test_token_value_013''
        , ''password_reset'', ''{"ip": "127.0.0.1"}''::jsonb, false)'
    , '30003', 'validate_token correctly raised error for wrong user');

-- ============================================================================
-- duplicate token value raises error (no target user, so no invalidation)
-- ============================================================================
select auth.create_token('tok_test', pg_temp.ctx_bigint('admin'), 'tok-test-14a', null, 'tok_test_oid_dup', null
    , 'email_verification', 'email', 'test_token_value_014_dup');

select pg_temp.expect_raises('select auth.create_token(''tok_test'', {admin}, ''tok-test-14b'', null, ''tok_test_oid_dup2'', null
        , ''email_verification'', ''email'', ''test_token_value_014_dup'')'
    , '30004', 'duplicate token value correctly raised error');

-- ============================================================================
-- set_token_as_used_by_token works without providing uid
-- ============================================================================
do $$
begin
    perform pg_temp.ctx_set('token_uid_15', (select ct.___token_uid
                                             from auth.create_token('tok_test', pg_temp.ctx_bigint('admin'), 'tok-test-15a'
                                                 , pg_temp.ctx_bigint('target'), 'tok_test_oid', null, 'password_reset', 'email'
                                                 , 'test_token_value_015') ct));
end $$;

select pg_temp.expect_eq(
    (select jsonb_build_object('state', st.__token_state_code, 'uid', st.__token_uid)
     from auth.set_token_as_used_by_token('tok_test', pg_temp.ctx_bigint('admin'), 'tok-test-15b', 'test_token_value_015'
         , 'password_reset', '{"ip": "127.0.0.1"}'::jsonb) st)
    , jsonb_build_object('state', 'used', 'uid', pg_temp.ctx_get('token_uid_15'))
    , 'set_token_as_used_by_token works');
