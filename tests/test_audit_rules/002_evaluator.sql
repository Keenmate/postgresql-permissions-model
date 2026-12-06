-- ============================================================================
-- The evaluator, against a user who signed in through ru_aad:
--   email Eva.Novak@FGH.com, username ru_eva,
--   provider groups FGH, Finance Leads; claims {country CZ, address {city Brno}, tags [a, B]}
-- ============================================================================
select pg_temp.ctx_set('eva', pg_temp.ru_login('eva', 'ru_aad', array['FGH', 'Finance Leads']
    , '{"country": "CZ", "address": {"city": "Brno"}, "tags": ["a", "B"]}', 'Eva.Novak@FGH.com'));

-- the evaluator: the rule against eva's ru_aad subject (or another provider's)
create or replace function pg_temp.ru_eval(_rule jsonb, _provider text default 'ru_aad') returns boolean
    language sql
as
$$
select unsecure.evaluate_rule(_rule, unsecure.get_rule_subject(pg_temp.ctx_bigint('eva'), _provider));
$$;

select pg_temp.expect_eq(pg_temp.ru_eval('{"mode": "always"}'), true, 'always');
select pg_temp.expect_eq(pg_temp.ru_eval('{"mode": "never"}'), false, 'never');
select pg_temp.expect_eq(pg_temp.ru_eval(null), false, 'null rule never matches');
select pg_temp.expect_eq(pg_temp.ru_eval('{"mode": "conditional", "conditions": [{"field": "email", "op": "is", "values": ["eva.novak@fgh.com"]}]}'), true, 'email is (case-insensitive)');
select pg_temp.expect_eq(pg_temp.ru_eval('{"mode": "conditional", "conditions": [{"field": "email", "op": "is_not", "values": ["eva.novak@fgh.com"]}]}'), false, 'email is_not');
select pg_temp.expect_eq(pg_temp.ru_eval('{"mode": "conditional", "conditions": [{"field": "email_domain", "op": "is_one_of", "values": ["abc.com", "FGH.com"]}]}'), true, 'email_domain is_one_of');
select pg_temp.expect_eq(pg_temp.ru_eval('{"mode": "conditional", "conditions": [{"field": "email_domain", "op": "is_not_one_of", "values": ["abc.com", "cde.com"]}]}'), true, 'email_domain is_not_one_of');
select pg_temp.expect_eq(pg_temp.ru_eval('{"mode": "conditional", "conditions": [{"field": "email", "op": "ends_with", "values": ["@abc.com", "@fgh.com"]}]}'), true, 'email ends_with');
select pg_temp.expect_eq(pg_temp.ru_eval('{"mode": "conditional", "conditions": [{"field": "email", "op": "ends_with", "values": ["@fgh.cz"]}]}'), false, 'email ends_with no match');
select pg_temp.expect_eq(pg_temp.ru_eval('{"mode": "conditional", "conditions": [{"field": "username", "op": "regex", "values": ["^RU_E"]}]}'), true, 'username regex');
select pg_temp.expect_eq(pg_temp.ru_eval('{"mode": "conditional", "conditions": [{"field": "provider_code", "op": "is", "values": ["ru_aad"]}]}'), true, 'provider_code is');
select pg_temp.expect_eq(pg_temp.ru_eval('{"mode": "conditional", "conditions": [{"field": "provider_groups", "op": "includes", "values": ["fgh"]}]}'), true, 'provider_groups includes one');
select pg_temp.expect_eq(pg_temp.ru_eval('{"mode": "conditional", "conditions": [{"field": "provider_groups", "op": "includes", "values": ["FGH", "Finance Leads"]}]}'), true, 'provider_groups includes both');
select pg_temp.expect_eq(pg_temp.ru_eval('{"mode": "conditional", "conditions": [{"field": "provider_groups", "op": "includes", "values": ["FGH", "FGH Admins"]}]}'), false, 'provider_groups includes a missing one');
select pg_temp.expect_eq(pg_temp.ru_eval('{"mode": "conditional", "conditions": [{"field": "provider_groups", "op": "is_one_of", "values": ["ABC", "Finance Leads"]}]}'), true, 'provider_groups is_one_of');
select pg_temp.expect_eq(pg_temp.ru_eval('{"mode": "conditional", "conditions": [{"field": "provider_groups", "op": "is_not_one_of", "values": ["FGH"]}]}'), false, 'provider_groups is_not_one_of');
select pg_temp.expect_eq(pg_temp.ru_eval('{"mode": "conditional", "conditions": [{"field": "provider_roles", "op": "includes", "values": ["admin"]}]}'), false, 'provider_roles empty includes');
select pg_temp.expect_eq(pg_temp.ru_eval('{"mode": "conditional", "conditions": [{"field": "provider_roles", "op": "is_not_one_of", "values": ["guest"]}]}'), true, 'provider_roles empty is_not_one_of');
select pg_temp.expect_eq(pg_temp.ru_eval('{"mode": "conditional", "conditions": [{"field": "provider_groups", "op": "includes", "values": [{"value": "FGH", "label": "Azure FGH"}]}]}'), true, 'labelled value');
select pg_temp.expect_eq(pg_temp.ru_eval('{"mode": "conditional", "conditions": [{"field": "claims.country", "op": "is", "values": ["cz"]}]}'), true, 'claim');
select pg_temp.expect_eq(pg_temp.ru_eval('{"mode": "conditional", "conditions": [{"field": "claims.address.city", "op": "is_one_of", "values": ["Praha", "Brno"]}]}'), true, 'nested claim');
select pg_temp.expect_eq(pg_temp.ru_eval('{"mode": "conditional", "conditions": [{"field": "claims.tags", "op": "includes", "values": ["b", "A"]}]}'), true, 'array claim includes');
select pg_temp.expect_eq(pg_temp.ru_eval('{"mode": "conditional", "conditions": [{"field": "claims.department", "op": "is", "values": ["finance"]}]}'), false, 'missing claim is');
select pg_temp.expect_eq(pg_temp.ru_eval('{"mode": "conditional", "conditions": [{"field": "claims.department", "op": "is_not", "values": ["finance"]}]}'), true, 'missing claim is_not');
select pg_temp.expect_eq(pg_temp.ru_eval('{"mode": "conditional", "combinator": "and", "conditions": [
        {"field": "email_domain", "op": "is", "values": ["fgh.com"]},
        {"field": "claims.country", "op": "is", "values": ["SK"]}]}'), false, 'and: one false');
select pg_temp.expect_eq(pg_temp.ru_eval('{"mode": "conditional", "combinator": "or", "conditions": [
        {"field": "email_domain", "op": "is", "values": ["abc.com"]},
        {"field": "claims.country", "op": "is", "values": ["CZ"]}]}'), true, 'or: one true');
select pg_temp.expect_eq(pg_temp.ru_eval('{"mode": "conditional", "conditions": [
        {"field": "email_domain", "op": "is", "values": ["fgh.com"]},
        {"field": "claims.country", "op": "is", "values": ["SK"]}]}'), false, 'default combinator is and');
select pg_temp.expect_eq(pg_temp.ru_eval('{"mode": "conditional", "combinator": "and", "conditions": [
        {"field": "provider_groups", "op": "includes", "values": ["FGH"]},
        {"combinator": "or", "conditions": [
            {"field": "provider_code", "op": "is", "values": ["google"]},
            {"combinator": "and", "conditions": [
                {"field": "claims.country", "op": "is", "values": ["CZ"]},
                {"field": "claims.address.city", "op": "is", "values": ["Brno"]}]}]}]}'), true, 'nested groups');

-- the subject comes from the given provider identity only
select pg_temp.expect_eq(pg_temp.ru_eval('{"mode": "conditional", "conditions": [{"field": "provider_groups", "op": "includes", "values": ["FGH"]}]}', 'ru_pwd')
    , false, 'another provider sees no groups');
select pg_temp.expect_eq(pg_temp.ru_eval('{"mode": "conditional", "conditions": [{"field": "email_domain", "op": "is", "values": ["fgh.com"]}]}', null)
    , true, 'no provider still has the email');
