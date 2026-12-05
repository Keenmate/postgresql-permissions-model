-- ============================================================================
-- accept_invitation / reject_invitation take the invitation uuid (the secret
-- sent to the recipient), not the guessable sequential id. The id-based
-- overloads are gone; an unknown uuid, or one of another tenant, raises 39001.
-- ============================================================================
select pg_temp.expect_count(
    'select
     from pg_proc p
              inner join pg_namespace n on n.oid = p.pronamespace
     where n.nspname = ''auth''
       and p.proname in (''accept_invitation'', ''reject_invitation'')
       and ''bigint''::regtype = p.proargtypes[3]'
    , 0, 'no id-based accept_invitation / reject_invitation');

select pg_temp.expect_raises('select * from auth.accept_invitation(''t'', {admin_b_id}, ''c'', gen_random_uuid(), {admin_b_id}, null, {b_id})'
    , '39001', 'accept_invitation with an unknown uuid');
select pg_temp.expect_raises('select * from auth.reject_invitation(''t'', {admin_b_id}, ''c'', gen_random_uuid(), null, {b_id})'
    , '39001', 'reject_invitation with an unknown uuid');
select pg_temp.expect_raises('select * from auth.accept_invitation(''t'', {admin_b_id}, ''c'', ''{inv_a_uuid}''::uuid, {admin_b_id}, null, {b_id})'
    , '39001', 'accept_invitation with A''s uuid from B');

-- ============================================================================
-- Own tenant: accept by uuid
-- ============================================================================
do $$
declare
    __admin_b_id    bigint := pg_temp.ctx_bigint('admin_b_id');
    __b_id          int    := pg_temp.ctx_int('b_id');
    __member_id     bigint := pg_temp.ctx_bigint('member_id');
    __invitation_id bigint;
    __uuid          uuid;
begin
    select i.__invitation_id, i.__uuid
    from auth.create_invitation('t', __admin_b_id, 'c', __b_id, 'audit02_uuid@example.com') i
    into __invitation_id, __uuid;

    perform auth.accept_invitation('t', __admin_b_id, 'c', __uuid, __member_id, null, __b_id);

    perform pg_temp.expect_eq((select target_user_id from auth.invitation where invitation_id = __invitation_id), __member_id
        , 'own tenant: invitation accepted by uuid');
end $$;
