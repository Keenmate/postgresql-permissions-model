-- ============================================================================
-- 008: Invalid input - must provide path or non-empty id; invalid ltree rejected
-- ============================================================================
-- assign with neither path nor id raises
select pg_temp.expect_raises('select from auth.assign_resource_access(_created_by := ''test'', _user_id := {actor}, _correlation_id := null
    , _resource_type := ''fsitem'', _target_user_id := {user2}, _access_flags := array [''read''])'
    , '35010', 'Empty id + null path rejected');

-- invalid ltree label (slash) rejected
select pg_temp.expect_raises('select ''has/slash.not_allowed''::ext.ltree', '42601', 'Invalid ltree label rejected at cast');

-- helpers.path_to_ltree with default '/', custom '.' and '|' separators
select pg_temp.expect_eq(helpers.path_to_ltree('/srv/data/organization-123/report.pdf')::text
    , 'srv.data.organization_123.report_pdf', 'helpers.path_to_ltree with default / separator');

-- custom dot separator (e.g. Java package, dot-delimited namespace)
select pg_temp.expect_eq(helpers.path_to_ltree('com.example.module', '.')::text, 'com.example.module'
    , 'helpers.path_to_ltree with . separator');

select pg_temp.expect_eq(helpers.path_to_ltree('a|b|c', '|')::text, 'a.b.c', 'helpers.path_to_ltree with | separator');

-- empty separator is rejected
select pg_temp.expect_raises('select helpers.path_to_ltree(''abc'', '''')', '22023', 'empty separator rejected');

-- check constraint enforced at direct insert too
select pg_temp.expect_raises('insert into auth.resource_access (created_by, updated_by, tenant_id, resource_type, root_type
                                  , resource_id, resource_path, user_id, access_flag, is_deny)
    values (''test'', ''test'', 1, ''fsitem'', ''fsitem'', ''{}''::jsonb, null, {user2}, ''read'', false)'
    , '23514', 'ra_path_or_id constraint rejects empty id + null path');

-- has_resource_access with both null raises 35010 (not silent false)
select pg_temp.expect_raises('select auth.has_resource_access({user2}, ''test-corr-008-5'', ''fsitem'')'
    , '35010', 'has_resource_access rejects empty id + null path');

-- has_resource_access also raises for system user (assert runs before shortcut)
--   user 1 on purpose: this case tests the order against the user-1 shortcut
select pg_temp.expect_raises('select auth.has_resource_access(1, ''test-corr-008-6'', ''fsitem'')'
    , '35010', 'has_resource_access rejects both-null even for system user');

-- get_resource_access_flags raises on both-null
select pg_temp.expect_raises('select from auth.get_resource_access_flags({user2}, ''test-corr-008-7'', ''fsitem'')'
    , '35010', 'get_resource_access_flags rejects both-null');

-- get_resource_access_matrix raises on both-null
select pg_temp.expect_raises('select from auth.get_resource_access_matrix({user2}, ''test-corr-008-8'', ''fsitem'')'
    , '35010', 'get_resource_access_matrix rejects both-null');

-- get_resource_grants raises on both-null (before permission check)
select pg_temp.expect_raises('select from auth.get_resource_grants({actor}, ''test-corr-008-9'', ''fsitem'')'
    , '35010', 'get_resource_grants rejects both-null');
