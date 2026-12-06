-- provider that allows group mapping, three internal groups (type switching, enable/disable, lock/unlock)
do $$
begin
    perform auth.create_provider('gt_test', 1, 'gt-setup', 'gt_test_prov', 'Group Types Test Provider', true
        , _allows_group_mapping := true);

    perform pg_temp.ctx_set('group1', (select g.__user_group_id from auth.create_user_group('gt_test', 1, 'gt-setup', 'GT Test Internal Group 1') g));
    perform pg_temp.ctx_set('group2', (select g.__user_group_id from auth.create_user_group('gt_test', 1, 'gt-setup', 'GT Test Internal Group 2') g));
    perform pg_temp.ctx_set('group3', (select g.__user_group_id from auth.create_user_group('gt_test', 1, 'gt-setup', 'GT Test Internal Group 3') g));
end $$;
