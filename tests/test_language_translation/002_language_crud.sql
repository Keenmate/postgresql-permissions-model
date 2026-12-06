-- every successful call runs as lt_admin (languages.* in tenant 1)

-- ============================================================================
-- Create language
-- ============================================================================
do $$
declare
    __lang record;
begin
    select * into __lang
    from public.create_language('test', pg_temp.ctx_bigint('lt_admin'), 'fxlt-1', 'de', 'Deutsch',
        _is_frontend_language := true, _is_backend_language := true,
        _frontend_logical_order := 2, _backend_logical_order := 2);

    perform pg_temp.ctx_set('de_created', jsonb_build_object('code', __lang.__code, 'value', __lang.__value
        , 'is_frontend', __lang.__is_frontend_language, 'is_backend', __lang.__is_backend_language
        , 'frontend_order', __lang.__frontend_logical_order));
end $$;

select pg_temp.expect_eq(pg_temp.ctx_jsonb('de_created')
    , '{"code": "de", "value": "Deutsch", "is_frontend": true, "is_backend": true, "frontend_order": 2}'::jsonb
    , 'German language created');

-- ============================================================================
-- Default flag enforcement - new default unsets previous
-- ============================================================================
do $$
declare
    __lang record;
begin
    -- French as new default frontend
    select * into __lang
    from public.create_language('test', pg_temp.ctx_bigint('lt_admin'), 'fxlt-2', 'fr', 'Français',
        _is_frontend_language := true, _is_default_frontend := true,
        _frontend_logical_order := 3);

    perform pg_temp.ctx_set('fr_is_default', __lang.__is_default_frontend);
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('fr', pg_temp.ctx_bool('fr_is_default')
        , 'en', (select is_default_frontend from const.language where code = 'en'))
    , '{"fr": true, "en": false}'::jsonb, 'French is new default, English unset');

-- restore English as default frontend
select public.update_language('test', pg_temp.ctx_bigint('lt_admin'), 'fxlt-3', 'en', _is_default_frontend := true);

select pg_temp.expect_eq(
    (select string_agg(code || ':' || is_default_frontend, ',' order by code) from const.language where code in ('en', 'fr'))
    , 'en:true,fr:false', 'update_language makes English the default again and unsets French');

-- ============================================================================
-- Update language value
-- ============================================================================
select pg_temp.expect_eq(
    (select l.__value from public.update_language('test', pg_temp.ctx_bigint('lt_admin'), 'fxlt-4', 'de', _value := 'German') l)
    , 'German', 'Language value updated to "German"');

-- ============================================================================
-- Readers (no permission check: open metadata)
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('code', l.__code, 'value', l.__value) from public.get_language('de') l)
    , '{"code": "de", "value": "German"}'::jsonb, 'Got language (code=de, value=German)');

select pg_temp.expect_eq(
    (select string_agg(l.__code, ',') from public.get_languages(_is_frontend := true) l where l.__code in ('en', 'de', 'fr'))
    , 'en,fr,de', 'get_languages(frontend) returns en, fr, de ordered by value (English, Français, German)');

select pg_temp.expect_eq(
    (select string_agg(l.__code || ':' || l.__frontend_logical_order, ',') from public.get_frontend_languages() l
     where l.__code in ('en', 'de', 'fr'))
    , 'en:1,de:2,fr:3', 'get_frontend_languages ordered by logical order');

select pg_temp.expect_eq(
    (select l.__code from public.get_default_language(_is_frontend := true) l)
    , 'en', 'Default frontend language is "en"');

-- ============================================================================
-- Denials: language writes need the permission in tenant 1
-- ============================================================================
select pg_temp.expect_raises('select public.create_language(''test'', {lt_nobody}, ''fxlt-d1'', ''it'', ''Italiano'')'
    , '32001', 'a user without permissions cannot create a language');

select pg_temp.expect_raises('select public.create_language(''test'', {lt_admin_b}, ''fxlt-d2'', ''it'', ''Italiano'')'
    , '32001', 'tenant-b admin cannot create a language (global object)');

select pg_temp.expect_eq((select count(*) from const.language where code = 'it'), 0::bigint
    , 'the refused language was not created');

select pg_temp.expect_raises('select public.update_language(''test'', {lt_admin_b}, ''fxlt-d3'', ''de'', _value := ''Hacked'')'
    , '32001', 'tenant-b admin cannot update a language');

select pg_temp.expect_eq((select value from const.language where code = 'de'), 'German'
    , 'the refused update left the language unchanged');
