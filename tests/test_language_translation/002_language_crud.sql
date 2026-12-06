-- ============================================================================
-- Create language with permission check
-- ============================================================================
do $$
declare
    __lang record;
begin
    select * into __lang
    from public.create_language('test', 1, 'test-corr-1', 'de', 'Deutsch',
        _is_frontend_language := true, _is_backend_language := true,
        _frontend_logical_order := 2, _backend_logical_order := 2);

    perform pg_temp.ctx_set('de_created', jsonb_build_object('code', __lang.__code, 'value', __lang.__value
        , 'is_frontend', __lang.__is_frontend_language));
end $$;

select pg_temp.expect_eq(pg_temp.ctx_jsonb('de_created')
    , '{"code": "de", "value": "Deutsch", "is_frontend": true}'::jsonb, 'German language created');

-- ============================================================================
-- Default flag enforcement - new default unsets previous
-- ============================================================================
do $$
declare
    __lang record;
begin
    -- French as new default frontend
    select * into __lang
    from public.create_language('test', 1, 'test-corr-2', 'fr', 'Français',
        _is_frontend_language := true, _is_default_frontend := true,
        _frontend_logical_order := 3);

    perform pg_temp.ctx_set('fr_is_default', __lang.__is_default_frontend);
end $$;

select pg_temp.expect_eq(
    jsonb_build_object('fr', pg_temp.ctx_bool('fr_is_default')
        , 'en', (select is_default_frontend from const.language where code = 'en'))
    , '{"fr": true, "en": false}'::jsonb, 'French is new default, English unset');

-- restore English as default frontend
select public.update_language('test', 1, 'test-corr-2b', 'en', _is_default_frontend := true);

-- ============================================================================
-- Update language value
-- ============================================================================
select pg_temp.ctx_set('de_updated_value',
    (select l.__value from public.update_language('test', 1, 'test-corr-3', 'de', _value := 'German') l));

select pg_temp.expect_eq(pg_temp.ctx_get('de_updated_value'), 'German', 'Language value updated to "German"');

-- ============================================================================
-- Get single language
-- ============================================================================
select pg_temp.expect_eq(
    (select jsonb_build_object('code', l.__code, 'value', l.__value) from public.get_language('de') l)
    , '{"code": "de", "value": "German"}'::jsonb, 'Got language (code=de, value=German)');

-- ============================================================================
-- Get frontend languages
-- ============================================================================
select pg_temp.expect_true(
    (select count(*) from public.get_languages(_is_frontend := true)) >= 2
    , 'Found at least 2 frontend languages');

-- ============================================================================
-- Get frontend languages ordered by logical_order
-- ============================================================================
select pg_temp.expect_true(
    (select l.__code from public.get_frontend_languages() l limit 1) is not null
    , 'First frontend language returned');

-- ============================================================================
-- Get default frontend language
-- ============================================================================
select pg_temp.expect_eq(
    (select l.__code from public.get_default_language(_is_frontend := true) l)
    , 'en', 'Default frontend language is "en"');
