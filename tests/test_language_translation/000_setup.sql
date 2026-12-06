-- ============================================================================
-- SETUP: callers for the language and translation functions
--
-- Languages and translations are global: every write checks its permission in tenant 1;
-- search_translations checks translations.read_translations in the caller's tenant and reads
-- the global (tenant 1) rows.
--
--   lt_admin     tenant 1: every languages.* / translations.* permission the suite calls
--   lt_admin_b   the same permissions in tenant lt_b only (writes refused, search in lt_b allowed)
--   lt_nobody    no permissions
--
-- Translations live in data group 'fxlt_labels'; every call uses a correlation id 'fxlt-<n>'.
--
-- context keys: lt_b, lt_admin, lt_admin_ps, lt_admin_b, lt_admin_b_ps, lt_nobody
-- (later files add: de_created, fr_is_default, greeting_en_id, greeting_fr_id, farewell_en_id,
--  copy_1, copy_2, copy_3)
-- ============================================================================
do $$
declare
    __b int := pg_temp.new_tenant('lt_b');
    __perms text[] := array['languages.create_language', 'languages.update_language', 'languages.delete_language'
        , 'translations.create_translation', 'translations.update_translation', 'translations.delete_translation'
        , 'translations.copy_translations', 'translations.read_translations'];
begin
    perform pg_temp.new_admin('lt_admin', 1, __perms);
    perform pg_temp.new_admin('lt_admin_b', __b, __perms);
    perform pg_temp.new_user('lt_nobody');end $$;
