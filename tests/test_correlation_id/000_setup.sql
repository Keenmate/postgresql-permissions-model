-- ============================================================================
-- SETUP: a target user and the readers
--
--   corr_user      target of the user events, actor of the journal entries
--   cid_reader     tenant 1: journal.read_global_journal, authentication.read_all_user_events
--   cid_reader_b   tenant cid_b: journal.read_journal, authentication.read_user_events
--   cid_nobody     no permissions
--
-- context keys: cid_b, corr_user, cid_reader, cid_reader_ps, cid_reader_b, cid_reader_b_ps, cid_nobody
-- (later files add: journal_corr, null_marker, event_corr, search_j_corr, search_t_corr, search_ue_corr)
-- ============================================================================
do $$
declare
    __b int := pg_temp.new_tenant('cid_b');
begin
    perform pg_temp.new_user('corr_user');
    perform pg_temp.new_admin('cid_reader', 1, array['journal.read_global_journal', 'authentication.read_all_user_events']);
    perform pg_temp.new_admin('cid_reader_b', __b, array['journal.read_journal', 'authentication.read_user_events']);
    perform pg_temp.new_user('cid_nobody');end $$;
