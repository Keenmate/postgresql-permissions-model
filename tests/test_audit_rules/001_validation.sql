-- ============================================================================
-- Rules are validated on save, against the const vocabulary (40001)
-- ============================================================================

-- invalid rules are rejected when saving
select pg_temp.expect_raises('select * from auth.create_rule(''ru'', {fgh_admin}, ''ru'', ''missing rule'', null, _tenant_id := {fgh})'
    , '40001', 'missing rule');
select pg_temp.expect_raises('select * from auth.create_rule(''ru'', {fgh_admin}, ''ru'', ''not an object'', ''"always"'', _tenant_id := {fgh})'
    , '40001', 'not an object');
select pg_temp.expect_raises('select * from auth.create_rule(''ru'', {fgh_admin}, ''ru'', ''missing mode'', ''{"combinator": "and", "conditions": [{"field": "email", "op": "is", "values": ["a@b.c"]}]}'', _tenant_id := {fgh})'
    , '40001', 'missing mode');
select pg_temp.expect_raises('select * from auth.create_rule(''ru'', {fgh_admin}, ''ru'', ''unknown mode'', ''{"mode": "sometimes"}'', _tenant_id := {fgh})'
    , '40001', 'unknown mode');
select pg_temp.expect_raises('select * from auth.create_rule(''ru'', {fgh_admin}, ''ru'', ''conditional without conditions'', ''{"mode": "conditional", "combinator": "and", "conditions": []}'', _tenant_id := {fgh})'
    , '40001', 'conditional without conditions');
select pg_temp.expect_raises('select * from auth.create_rule(''ru'', {fgh_admin}, ''ru'', ''unknown combinator'', ''{"mode": "conditional", "combinator": "xor", "conditions": [{"field": "email", "op": "is", "values": ["a@b.c"]}]}'', _tenant_id := {fgh})'
    , '40001', 'unknown combinator');
select pg_temp.expect_raises('select * from auth.create_rule(''ru'', {fgh_admin}, ''ru'', ''unknown field'', ''{"mode": "conditional", "conditions": [{"field": "phone", "op": "is", "values": ["1"]}]}'', _tenant_id := {fgh})'
    , '40001', 'unknown field');
select pg_temp.expect_raises('select * from auth.create_rule(''ru'', {fgh_admin}, ''ru'', ''unknown op'', ''{"mode": "conditional", "conditions": [{"field": "email", "op": "like", "values": ["a%"]}]}'', _tenant_id := {fgh})'
    , '40001', 'unknown op');
select pg_temp.expect_raises('select * from auth.create_rule(''ru'', {fgh_admin}, ''ru'', ''no values'', ''{"mode": "conditional", "conditions": [{"field": "email", "op": "is_one_of", "values": []}]}'', _tenant_id := {fgh})'
    , '40001', 'no values');
select pg_temp.expect_raises('select * from auth.create_rule(''ru'', {fgh_admin}, ''ru'', ''values not an array'', ''{"mode": "conditional", "conditions": [{"field": "email", "op": "is", "values": "a@b.c"}]}'', _tenant_id := {fgh})'
    , '40001', 'values not an array');
select pg_temp.expect_raises('select * from auth.create_rule(''ru'', {fgh_admin}, ''ru'', ''is with two values'', ''{"mode": "conditional", "conditions": [{"field": "email", "op": "is", "values": ["a@b.c", "d@e.f"]}]}'', _tenant_id := {fgh})'
    , '40001', 'is with two values');
select pg_temp.expect_raises('select * from auth.create_rule(''ru'', {fgh_admin}, ''ru'', ''empty value'', ''{"mode": "conditional", "conditions": [{"field": "email", "op": "is_one_of", "values": ["a@b.c", ""]}]}'', _tenant_id := {fgh})'
    , '40001', 'empty value');
select pg_temp.expect_raises('select * from auth.create_rule(''ru'', {fgh_admin}, ''ru'', ''includes on a single-value field'', ''{"mode": "conditional", "conditions": [{"field": "email", "op": "includes", "values": ["a@b.c"]}]}'', _tenant_id := {fgh})'
    , '40001', 'includes on a single-value field');
select pg_temp.expect_raises('select * from auth.create_rule(''ru'', {fgh_admin}, ''ru'', ''invalid regex'', ''{"mode": "conditional", "conditions": [{"field": "username", "op": "regex", "values": ["(abc"]}]}'', _tenant_id := {fgh})'
    , '40001', 'invalid regex');
select pg_temp.expect_raises('select * from auth.create_rule(''ru'', {fgh_admin}, ''ru'', ''claims without a path'', ''{"mode": "conditional", "conditions": [{"field": "claims.", "op": "is", "values": ["CZ"]}]}'', _tenant_id := {fgh})'
    , '40001', 'claims without a path');
select pg_temp.expect_raises('select * from auth.create_rule(''ru'', {fgh_admin}, ''ru'', ''invalid nested group'', ''{"mode": "conditional", "combinator": "or", "conditions": [{"field": "email", "op": "is", "values": ["a@b.c"]}, {"combinator": "and", "conditions": [{"field": "email", "op": "nope", "values": ["x"]}]}]}'', _tenant_id := {fgh})'
    , '40001', 'invalid nested group');
select pg_temp.expect_raises('select * from auth.create_rule(''ru'', {fgh_admin}, ''ru'', ''condition without field'', ''{"mode": "conditional", "conditions": [{"op": "is", "values": ["x"]}]}'', _tenant_id := {fgh})'
    , '40001', 'condition without field');

-- valid rules are saved as written: ru_save creates the rule and returns what was stored
create or replace function pg_temp.ru_save(_rule jsonb) returns jsonb
    language plpgsql
as
$$
declare
    __id int;
begin
    select r.__rule_id from auth.create_rule('ru', pg_temp.ctx_bigint('fgh_admin'), 'ru', 'RU valid ' || md5(_rule::text), _rule
        , _tenant_id := pg_temp.ctx_int('fgh')) r into __id;
    return (select rule from auth.rule where rule_id = __id);
end;
$$;

select pg_temp.expect_eq(pg_temp.ru_save(v.rule), v.rule, 'saved ' || left(v.rule::text, 60))
from (select '{"mode": "always"}'::jsonb as rule) v;
select pg_temp.expect_eq(pg_temp.ru_save(v.rule), v.rule, 'saved ' || left(v.rule::text, 60))
from (select '{"mode": "never"}'::jsonb as rule) v;
select pg_temp.expect_eq(pg_temp.ru_save(v.rule), v.rule, 'saved ' || left(v.rule::text, 60))
from (select '{"mode": "conditional", "conditions": [{"field": "email_domain", "op": "is_one_of", "values": ["fgh.com", "fgh.cz"]}]}'::jsonb as rule) v;
select pg_temp.expect_eq(pg_temp.ru_save(v.rule), v.rule, 'saved ' || left(v.rule::text, 60))
from (select '{"mode": "conditional", "combinator": "and", "conditions": [
    {"field": "provider_groups", "op": "includes", "values": [{"value": "8f1c-fgh", "label": "Azure FGH"}]},
    {"combinator": "or", "conditions": [
        {"field": "provider_code", "op": "is", "values": ["ru_aad"]},
        {"field": "claims.address.country", "op": "is", "values": ["CZ"]}]}]}'::jsonb as rule) v;
select pg_temp.expect_eq(pg_temp.ru_save(v.rule), v.rule, 'saved ' || left(v.rule::text, 60))
from (select '{"mode": "conditional", "combinator": "or", "conditions": [
    {"field": "username", "op": "regex", "values": ["^ru_[a-z]+$"]},
    {"field": "email", "op": "ends_with", "values": ["@fgh.com"]},
    {"field": "provider_roles", "op": "is_not_one_of", "values": ["guest"]},
    {"field": "email", "op": "is_not", "values": ["x@y.z"]}]}'::jsonb as rule) v;
