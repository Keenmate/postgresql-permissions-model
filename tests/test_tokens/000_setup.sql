-- svc: a token service holding exactly the three token permissions in tenant 1; svc_b the same only in
-- tenant B; validator only tokens.validate_token; nobody no permissions. target / other own the tokens.
do $$
declare
    __b int := pg_temp.new_tenant('b');
begin
    perform pg_temp.new_admin('svc', 1, array['tokens.create_token', 'tokens.validate_token', 'tokens.set_as_used']);
    perform pg_temp.new_admin('svc_b', __b, array['tokens.create_token', 'tokens.validate_token', 'tokens.set_as_used']);
    perform pg_temp.new_admin('validator', 1, array['tokens.validate_token']);
    perform pg_temp.new_user('nobody');
    perform pg_temp.new_user('target');
    perform pg_temp.new_user('other');
end $$;
