-- token functions need tokens.* ; tokens are global (auth.token has no tenant), so the permission
-- should count in tenant 1 only (D-04 / D-20)

select pg_temp.ctx_set('r', (select to_jsonb(ct)
                             from auth.create_token('tok_test', pg_temp.ctx_bigint('svc'), 'tok-perm-00', pg_temp.ctx_bigint('target')
                                 , 'tok_test_oid', null, 'password_reset', 'email', 'test_token_value_p00') ct));
select pg_temp.ctx_set('p_uid', pg_temp.ctx_jsonb('r') ->> '___token_uid');

-- ============================================================================
-- caller without any token permission
-- ============================================================================
select pg_temp.expect_raises('select auth.create_token(''tok_test'', {nobody}, ''tok-perm-01'', {target}, null, null
        , ''password_reset'', ''email'', ''test_token_value_p01'')'
    , '32001', 'create_token without tokens.create_token');

select pg_temp.expect_raises('select auth.validate_token(''tok_test'', {nobody}, ''tok-perm-02'', {target}, ''{p_uid}'', ''test_token_value_p00''
        , ''password_reset'', null, false)'
    , '32001', 'validate_token without tokens.validate_token');

select pg_temp.expect_raises('select auth.set_token_as_used(''tok_test'', {nobody}, ''tok-perm-03'', ''{p_uid}'', ''test_token_value_p00''
        , ''password_reset'', null)'
    , '32001', 'set_token_as_used without tokens.set_as_used');

select pg_temp.expect_raises('select auth.set_token_as_failed(''tok_test'', {nobody}, ''tok-perm-04'', ''{p_uid}'', ''test_token_value_p00''
        , ''password_reset'', null)'
    , '32001', 'set_token_as_failed without tokens.set_as_used');

select pg_temp.expect_raises('select auth.set_token_as_used_by_token(''tok_test'', {nobody}, ''tok-perm-05'', ''test_token_value_p00''
        , ''password_reset'', null)'
    , '32001', 'set_token_as_used_by_token without tokens.set_as_used');

select pg_temp.expect_raises('select auth.set_token_as_failed_by_token(''tok_test'', {nobody}, ''tok-perm-06'', ''test_token_value_p00''
        , ''password_reset'', null)'
    , '32001', 'set_token_as_failed_by_token without tokens.set_as_used');

-- ============================================================================
-- exactly the permission needed: validator holds only tokens.validate_token
-- ============================================================================
select pg_temp.expect_raises('select auth.create_token(''tok_test'', {validator}, ''tok-perm-07'', {target}, null, null
        , ''password_reset'', ''email'', ''test_token_value_p07'')'
    , '32001', 'validate-only caller cannot create a token');

select pg_temp.expect_raises('select auth.set_token_as_used(''tok_test'', {validator}, ''tok-perm-08'', ''{p_uid}'', ''test_token_value_p00''
        , ''password_reset'', null)'
    , '32001', 'validate-only caller cannot mark a token used');

select pg_temp.expect_eq(
    (select jsonb_build_object('uid', vt.___token_uid, 'state', vt.___token_state_code, 'user_id', vt.___user_id)
     from auth.validate_token('tok_test', pg_temp.ctx_bigint('validator'), 'tok-perm-09', pg_temp.ctx_bigint('target')
         , pg_temp.ctx_get('p_uid'), 'test_token_value_p00', 'password_reset', null, false) vt)
    , jsonb_build_object('uid', pg_temp.ctx_get('p_uid'), 'state', 'valid', 'user_id', pg_temp.ctx_bigint('target'))
    , 'validate-only caller validates');

-- ============================================================================
-- the token permissions held only in tenant B
-- ============================================================================
select pg_temp.expect_raises('select auth.create_token(''tok_test'', {svc_b}, ''tok-perm-10'', {target}, null, null
        , ''password_reset'', ''email'', ''test_token_value_p10'')'
    , '32001', 'tokens.create_token only in tenant B is denied (default tenant)');

select pg_temp.expect_raises('select auth.set_token_as_used_by_token(''tok_test'', {svc_b}, ''tok-perm-11'', ''test_token_value_p00''
        , ''password_reset'', null)'
    , '32001', 'set_token_as_used_by_token (no _tenant_id) with the permission only in tenant B is denied');

-- backlog B-35: create_token / validate_token / set_token_as_used / set_token_as_failed check tokens.* in the
-- caller's _tenant_id (025_functions_auth_token.sql:27, :105, :184, :262), but tokens are global: a tenant-B
-- service creates a password reset token for, validates and spends the tokens of any user (target is not in B)
select pg_temp.known_issue('B-35', $q$
    select pg_temp.expect_raises('select auth.create_token(''tok_test'', {svc_b}, ''tok-perm-12'', {target}, null, null
            , ''password_reset'', ''email'', ''test_token_value_p12'', _tenant_id := {b})'
        , '32001', 'tokens.create_token only in tenant B is denied (_tenant_id := B)')
$q$, 'tenant-B service creates a token');

select pg_temp.known_issue('B-35', $q$
    select pg_temp.expect_raises('select auth.validate_token(''tok_test'', {svc_b}, ''tok-perm-13'', {target}, ''{p_uid}'', ''test_token_value_p00''
            , ''password_reset'', null, false, _tenant_id := {b})'
        , '32001', 'tokens.validate_token only in tenant B is denied (_tenant_id := B)')
$q$, 'tenant-B service validates a token');

select pg_temp.known_issue('B-35', $q$
    select pg_temp.expect_raises('select auth.set_token_as_used(''tok_test'', {svc_b}, ''tok-perm-14'', ''{p_uid}'', ''test_token_value_p00''
            , ''password_reset'', null, _tenant_id := {b})'
        , '32001', 'tokens.set_as_used only in tenant B is denied (_tenant_id := B)')
$q$, 'tenant-B service spends a token');

select pg_temp.expect_eq((select token_state_code from auth.token where uid = pg_temp.ctx_get('p_uid'))
    , 'valid', 'the token is still valid after the denied and known-issue calls');
