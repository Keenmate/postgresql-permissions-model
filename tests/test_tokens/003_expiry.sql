-- expiry through the API: unsecure.expire_tokens runs at the end of create_token and validate_token and
-- marks every valid token past expires_at as expired (journal 15003). now() is the transaction start.

-- ============================================================================
-- a token created with an expiry in the past is expired by the same call
-- ============================================================================
select pg_temp.ctx_set('r', (select to_jsonb(ct)
                             from auth.create_token('tok_exp', pg_temp.ctx_bigint('svc'), 'tok-exp-01', pg_temp.ctx_bigint('target')
                                 , 'tok_test_oid', null, 'password_reset', 'email', 'test_token_value_e01'
                                 , now() - interval '1 hour') ct));

select pg_temp.expect_eq(
    (select jsonb_build_object('returned_expires_at', (pg_temp.ctx_jsonb('r') ->> '___expires_at')::timestamptz
                             , 'state', t.token_state_code, 'updated_by', t.updated_by)
     from auth.token t
     where t.token_id = (pg_temp.ctx_jsonb('r') ->> '___token_id')::bigint)
    , jsonb_build_object('returned_expires_at', now() - interval '1 hour', 'state', 'expired', 'updated_by', 'tok_exp')
    , 'token with a past expiry is stored expired');

select pg_temp.expect_eq(
    (select jsonb_build_object('keys', j.keys, 'action', j.data_payload ->> 'action'
                             , 'counted', (j.data_payload ->> 'expired_count')::int >= 1)
     from public.journal j
     where j.event_id = 15003
       and j.created_by = 'tok_exp'
     order by j.journal_id desc
     limit 1)
    , jsonb_build_object('keys', jsonb_build_object('token', 0), 'action', 'batch_expiration', 'counted', true)
    , 'expiry journaled as 15003 batch_expiration');

select pg_temp.expect_raises(format('select auth.validate_token(''tok_test'', {svc}, ''tok-exp-02'', {target}, %L, ''test_token_value_e01''
        , ''password_reset'', null, false)', pg_temp.ctx_jsonb('r') ->> '___token_uid')
    , '30002', 'expired token fails validation');

-- ============================================================================
-- a token whose time ran out while no token call happened (state still valid)
-- ============================================================================
select pg_temp.ctx_set('r', (select to_jsonb(ct)
                             from auth.create_token('tok_exp', pg_temp.ctx_bigint('svc'), 'tok-exp-03', pg_temp.ctx_bigint('target')
                                 , 'tok_test_oid', null, 'email_verification', 'email', 'test_token_value_e03') ct));
select pg_temp.ctx_set('e_uid', pg_temp.ctx_jsonb('r') ->> '___token_uid');

-- time passes: expires_at moves into the past, nothing touches the state (as in production)
update auth.token
set expires_at = now() - interval '1 minute'
where token_id = (pg_temp.ctx_jsonb('r') ->> '___token_id')::bigint;

-- backlog B-04: validate_token checks only token_state_code (025_functions_auth_token.sql:279), never expires_at;
-- expire_tokens runs after the lookup, so the first validation of a timed-out token passes
select pg_temp.known_issue('B-04', $q$
    select pg_temp.expect_raises('select auth.validate_token(''tok_test'', {svc}, ''tok-exp-04'', {target}, ''{e_uid}'', ''test_token_value_e03''
            , ''email_verification'', null, false)'
        , '30002', 'timed-out token fails validation')
$q$, 'first validation of a timed-out token');

-- any later token call expires it
select auth.create_token('tok_exp', pg_temp.ctx_bigint('svc'), 'tok-exp-05', pg_temp.ctx_bigint('other'), null, null
    , 'password_reset', 'email', 'test_token_value_e05');

select pg_temp.expect_eq((select token_state_code from auth.token where uid = pg_temp.ctx_get('e_uid'))
    , 'expired', 'the next create_token expires the timed-out token');

select pg_temp.expect_raises('select auth.validate_token(''tok_test'', {svc}, ''tok-exp-06'', {target}, ''{e_uid}'', ''test_token_value_e03''
        , ''email_verification'', null, false)'
    , '30002', 'timed-out token fails validation once expired');
