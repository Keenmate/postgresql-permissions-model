# Backlog

Open items not yet scheduled into an update script or a test pass. Each item says where it was found.
Close an item by striking it through with the commit or version that fixed it.

Source of the first batch: the test rework onto debee 1.5 (2026-12-05, commits `5f188e7`, `bd2d5b3`,
`d121a3f`; the other groups 2026-12-06). That rework changed style only, so everything below is still as described.

## Product bugs

- **B-01 Owner journal entries carry ids where names belong.** `auth.create_owner`
  (`070_update_permissions_v2-23.sql:1669`) writes event 11010 with `username` = the user id and
  `tenant_title` = the tenant id, so the message renders as `User "1088" was added to tenant "1026"`.
  `auth.create_tenant` (`071_update_permissions_v2-24.sql`, initial owner) puts the owner id in
  `username` as well. Owner changes are also logged as `tenant_user_added` (11010) rather than an owner
  event. Found by `test_ownership` (only asserts `action`).
- **B-02 Invalid group title reported as a missing group (to check).** In `test_ensure_functions/004`
  the "invalid title" case gets 33011 "User group (group id: 0) does not exist". Either the test feeds
  the wrong input or `auth.ensure_user_group_mappings` misreports a bad title. The converted test pins
  33011, so whichever is fixed must update it.
- **B-03 `auth.update_user_data` ignores `_tenant_id` (to check).** It always checks
  `users.update_user_data` in tenant 1, while `auth.get_user_data` checks `users.get_data` in `_tenant_id`.
  The tenant-1 check is probably the v2.9 "global user state" rule; then `_tenant_id` is dead and
  `get_user_data` is the odd one out. Decide which is intended.
- **B-04 An expired token still validates once.** `auth.validate_token` (`025_functions_auth_token.sql:253`)
  checks only `token_state_code = 'valid'`, never `expires_at`; `unsecure.expire_tokens` runs at the end
  of `validate_token` / in `create_token`, i.e. after the lookup. A token past `expires_at` with no token
  call since passes validation. The lookup's user filter is a no-op (`(... = _target_user_id) or true`)
  and the `select into` has no `order by`; the 30003 wrong-user check after the lookup still catches it.
  `test_tokens` "expired" sets the state by hand, so it never sees this.
- **B-06 `auth.update_outbound_api_key` journals updates that didn't happen.** For a missing or
  other-tenant id it updates nothing, returns no row and still writes 14002. Its return `select` doesn't
  filter `key_type = 'outbound'`, so an inbound key id returns that key unchanged
  (`026_functions_auth_apikey.sql`). Related, to check: `create_outbound_api_key` journals the raw
  `_service_code` but stores it lowercased; a missing key in `delete_outbound_api_key` /
  `update_outbound_api_key_secret` raises SQLSTATE 02000 (no_data) rather than a project code.
- **B-07 `delete_provider` on a non-existent code returns one row with a null id** (`test_provider_crud`
  006 says "returns no rows"). Pick one and align the function or the test.
- **B-08 `auth.get_resource_roles(_resource_type)` / `auth.get_resource_role_flags(code)` take no user id**,
  so they can't check permissions like other `auth.*` functions. Maybe meant as open metadata - decide.
- **B-05 Duplicate global MFA policy fails on the raw constraint** (23505) instead of a domain error
  (`test_mfa_policy` 009).

## Untested functions and paths

- **G-01 `auth.delete_tenant` is not tested.** `test_group_members_and_delete_tenant` case 5 claims to,
  but calls `unsecure.delete_tenant` like case 4.
- **G-02 `auth.get_tenant_owners` / `auth.get_group_owners`** are named in `test_ownership`'s
  description but no case calls them.
- **G-03 Changing a tenant's `is_removable` and code** (system admin) is named in `test_audit_tenancy`
  case 4 but not tested.
- **G-04 The `tenant_created` notification** is only checked for the trigger existing
  (`test_audit_tenant_templates`), never for a notification being sent.
- **G-05 `ensure_*` idempotency** (`test_ensure_functions`) counts rows only; nothing checks that
  existing rows are left unchanged.
- **G-06 No denied caller for the blacklist** (`create_blacklist_user`, `delete_blacklist_user`,
  `search_blacklist`): no user without the permission, none holding it only outside tenant 1. Deleting
  a blacklist id that doesn't exist and oid matching per provider are untested too.
- **G-07 "In tenant 1" is not tested** for `ensure_user_info` (`test_audit_preprovisioning`) and
  `update_user_data` (`test_user_data`): the denied caller has no permissions at all, never the
  permission in another tenant only.
- **G-08 `get_user_data` success path** (a user with `users.get_data` reading someone else) and the
  setter of the last selected tenant (tests set the column by `update`) are not tested.
- **G-09 `auth.has_permission` for a disabled or locked user** is never called
  (`test_disabled_locked_users` only tests `unsecure.recalculate_user_permissions`); nor what
  `enable_user` / `unlock_user` do to the cache.
- **G-11 Tokens:** no caller without `tokens.*`, `set_token_as_failed_by_token` never called, the 15002
  journal entry not checked, a duplicate token value for the same target user goes through silently
  (earlier token invalidated first) - intended?
- **G-12 MFA:** reuse of a recovery code and of a used/failed token is never tried; `test_mfa` 008 claims
  expired and wrong-type tokens but tests neither; the 5th MFA failure's `user_auto_locked` event and lock
  length are not checked (`test_audit_authentication` 8).
- **G-13 Lockout:** "attempts while locked don't count" never checks `failed_login_count`; window edge and
  the 24h decay are not tested (`test_auto_lockout`); `update_sys_param` permission path never runs
  (called as user 1 in `test_audit_authentication`).
- **G-14 Groups:** deleting a system group is never refused in a test; `set_user_group_as_hybrid` "keeps
  mappings" on a group without mappings and `set_user_group_as_internal` "removes non-manual members"
  without any (`test_group_types`); a mapping still adding a user after v2.20 (`test_audit_default_groups`,
  whose "owner marks B Everyone default" block never runs since the column is gone).
- **G-15 Platform groups:** a tenant-1 user with only `platform.read_platform_objects`, and who may call
  `update_tenant_platform_access`, are not tested; the 32001 denials don't check that nothing changed.
- **G-16 Group sync:** `groups.sync_members` held outside tenant 1 is never tried; "alice claims the user
  the sync created" checks only the outcome, not the user id.
- **G-17 Resource access:** permission denials for assign/deny/revoke (paths included) are never tried -
  every grant is made by a `system_admin`; `auth.delete_resource_role` only runs on a role without
  assignments (the cascade test deletes from `const.resource_role` directly); `test_audit_resource_access`
  inserts its fixtures into the tables, so only the read side is tested, and its one API deny runs as user 1.
- **G-18 Invitations:** the inviter holds `system_admin` and `tenant_2` is never used, so permissions and
  cross-tenant scoping are untested; 005 "add_group_member condition evaluated" is always `skipped`; 003's
  "added to group" can't fail (the target joined in 001).
- **G-19 Actions:** the disabled action is never checked on its own.
- **G-20 Global ops (`test_audit_global_ops`):** tenant-1 successes only check that nothing raised;
  resource roles and the tenant-B admin on event codes are not tested; `delete_language` targets a
  language that doesn't exist; description still says translations are validated against `_tenant_id`.
- **G-21 Event codes:** deleting a code still referenced by journal entries is never tried (the test
  deletes the journal rows first); "non-existent category" uses an out-of-range id too.
- **G-22 `test_setup_verification`** checks objects up to about v2.0 only (no rules, actions, templates,
  `platform.*`).
- **G-10 `test_audit_global_user_state` 002** only checks that the tenant-1 admin's and self-service
  calls don't raise; apart from the delete, nothing confirms they took effect. The tenant-1 admin never
  calls `verify_user_identity`, `update_user_preferences` or `disable_mfa`.

## Suites that call as user 1 (permission logic never runs)

User 1 passes every permission check straight away (CLAUDE.md test rule). These suites test mechanics
only; switch the callers to a dedicated user with an explicit perm set and add a second tenant:

| Suite | Calls as user 1 |
|---|---|
| `test_permission_crud` | every `auth.*` call: create_permission, create/update_perm_set, assign/unassign_permission, get_user_permissions |
| `test_permission_checks` | `delete_user_info`, `get_users_groups_and_permissions` (the `has_permission(1, ...)` case tests the shortcut on purpose) |
| `test_permission_cache_invalidation` | `auth.create_owner`, `auth.delete_owner` |
| `test_ensure_functions` | every `ensure_*` call |
| `test_tenant_crud` | update_tenant, create/delete_tenant, group members, create_user_group, get_tenant_users/groups, create/delete_owner |
| `test_ownership` | create_owner, delete_owner |
| `test_identity_and_providers` | every call: identity disable/enable/verify, get_user_identity(_by_email), get_user_by_provider_oid, get_user_last_selected_tenant, get_providers |
| `test_audit_and_user_ops` | create_user_event, get_user_audit_trail, get_security_events, search_user_events; `update_user_password` on another user (the only non-self password case) |
| `test_disabled_locked_users` | disable/lock/enable/unlock_user (the test is about the cache, not the permission) |
| `test_user_blacklist` | user creation (`register_user`, `ensure_user_info`, `create_user_info`, ...): a real caller might get a permission error before 33018 |
| `test_service_user_info` | `create_service_user_info` (column mapping only; no case for a caller without permission) |
| `test_group_crud` | every call: create/update/delete group, members, mappings, assign/unassign, group permission reads |
| `test_group_types` | every call: set external/hybrid/internal, create_external_user_group, enable/disable/lock/unlock |
| `test_auth_group_member_tenant` | every call, incl. `can_manage_user_group` ("tenant owner" case only shows user 1) |
| `test_mfa` | every call (enroll, confirm, status, challenge, attempt, disable) |
| `test_mfa_policy` | every call (create/delete/get policies, reset_mfa, is_mfa_required) |
| `test_search_functions` | every search call (api keys, outbound keys, users, groups, permissions, perm sets, tenants, journal, events) |
| `test_correlation_id` | `search_journal`, `search_user_events` |
| `test_event_code_management` | every call (event category/code/message create and delete, journal) |
| `test_language_translation` | every call (languages, translations, copy, search, delete) |
| `test_provider_crud` | every call (create/update/disable/enable/ensure/delete provider, get_provider_users, mapping) |
| `test_outbound_api_keys` | every call (permission and `search` vs `search_all` paths never run) |
| `test_tenant_soft_delete` | every call (delete/restore/purge only tested for state; denial is covered for a tenant-B admin in `test_audit_tenancy`) |

## Weak or misleading tests

- `test_permission_crud`: test 3 ("has_children") never reads `has_children`; test 6 deletes a perm set
  with plain SQL; test 7 is a setup step counted as a case; test 10 checks `>= 2`; test 14 only checks
  that an id came back (not the title/code a null title produces); test 16 compares row counts only.
  Tests 2 -> 3, 10, 16 form a chain: one failure fails all four.
- `test_permission_checks`: setup creates `pchk_test_group`, used by nothing; tests 13/14 check only
  perm_a/perm_b, not groups or the full list; setup inserts permissions with fixed `node_path` '998'/'997'
  and `on conflict do nothing`, so a leftover row is silently reused.
- `test_permission_cache_invalidation`: the `pg_proc` check matches by name only (no schema/overload);
  the test 9 assignment uses `on conflict do nothing`; tests 9 -> 10 and 11 -> 12 depend on each other.
- `test_short_code`: cases 1-4 and 11-12 scan every permission in the database; cases 10 and 14 only
  check that a column exists; cases 5, 6, 9 check the shape of the code, not its value; case 16 uses a
  hard-coded id 999999.
- `test_audit_permission_state`: the unknown-user check runs in tenant 1 with a hard-coded permission
  code, so it says nothing about tenant B; cases 2-6 bundle several checks under one PASS line.
- `test_tenant_crud`: "skipped (lifecycle covered by test_tenant_soft_delete)" always passes; pagination
  passes with 0 rows; get_tenant_groups checks `>= 1` (returns 3); several cases only check id not null.
- `test_group_members_and_delete_tenant`: case 1 only checks that the call doesn't raise; case 2 takes
  `limit 1` without `order by`.
- `test_audit_admin_hierarchy`: "the admin maps an Azure group to Tenant Admins" creates a rule
  mapping; several "the admin ..." cases run as `ah_padmin`, not `ah_admin`; the "AH Team" block adds a
  user to Tenant Members without asserting it; "tenant 1's too" aggregates every tenant's tenant_admin set
  (sees other suites' data).
- `test_audit_tenancy`: case 4 only checks that `create_tenant` returned an id, not that tenant D exists.
- `test_audit_tenant_templates`: "the edits are journaled" expects exactly 12 rows (breaks when a
  journaled operation is added).
- `test_audit_cross_tenant`: "A's API key user has no permission assignment" passes trivially if the key
  user lookup returns null; "no MFA policy created globally" only looks at `created_by = 't'`.
- `test_registration_login_events`: "NULL request_context stored as NULL" only calls step 1, which logs
  no event, so it passes on a missing row; provider registration/login event checks have no correlation
  filter (`>= 1`, `limit 1`, "count went up").
- `test_identity_and_providers`: "get_providers filters by is_active" creates no inactive provider;
  disable/enable only check the id is not null.
- `test_identity_user_data`: the journal check uses `@>` (extra keys pass); "unchanged" checks the journal,
  not the stored data.
- `test_audit_and_user_ops`: `get_security_events` / `get_user_audit_trail` check `count > 0` (any existing
  event passes); the last selected tenant is compared with the function's own result, not tenant 1.
- `test_user_blacklist`: pagination/search/reason filter check `> 0` / `>= 1`; returned columns never checked.
- `test_audit_preprovisioning`: rejected logins (Dan with another oid, Gina) check only the outcome code,
  not that no identity or user was created; Ivy never logs in.
- `test_disabled_locked_users`: "can recalculate after re-enable/unlock" checks only that nothing raises.
- `test_group_crud`: permission reads check `>= 1`, not which permission; create/update/member checks
  look at the id only (flags and member rows never read).
- `test_auth_group_member_tenant`: member/tenant lists check `>= 1`; setup uses `on conflict do nothing`
  (may reuse leftovers).
- `test_mfa_policy`: filter cases check `>= 1` per filter (an unfiltered result passes); hash checks
  compare the first code only.
- `test_mfa`: event checks match user + event type only (no correlation id or count).
- `test_audit_rules`: rebuilds via `unsecure.recalculate_*` directly; `get_rules` mapping count depends
  on file order; journal checks read only the first condition value.
- `test_audit_platform_groups`: "a platform group outside tenant 1" only proves the table constraint
  (raw `update`); the journal case takes the newest 13001 row, not the group it created.
- `test_audit_authentication`: test.json says "never user 1" but `update_sys_param` and MFA enrollment run
  as user 1; case 6 "persisted" checks only the unknown-email event.
- `test_search_functions`: four "executes" cases were `count >= 0` (now `expect_ok`); filters check
  `>= 1` without checking the row; pagination never checks `__total_items` or a second page.
- `test_correlation_id`: the search_journal filter case never asserts that the null-correlation entry is
  excluded (`total >= 1`).
- `test_outbound_api_keys`: totals `>= 4` / `>= 1` where the data gives exact numbers; get-by-id cases
  check only that an id came back.
- `test_api_keys`: perm set assignment checks `> 0` rows; "11 / 12 columns" cases check two columns;
  "returns created keys" accepts any total >= 3 in tenant 1; journal cases don't match the api_key_id.
- `test_resource_access`: 009 case 1 checks `>= 2` (exactly 3; the comment about the invoices deny is
  outdated) and duplicates 011 case 10; "grant counts per tenant" checks only `> 0`; "cache hit" never
  compares the group ids; the revoke count is never asserted.
- `test_resource_access_path`: `revoke_all` checks `>= 2` (exactly 2); tenant isolation calls
  `has_resource_access` in a tenant the user has nothing to do with, so `false` may not come from path
  scoping.
- `test_resource_roles` / `test_audit_resource_access`: flag checks use `@>` or `like` on text (extra
  flags pass, `"doc": 2` matches 20-29); `__source` never checked; idempotent create never checks the
  existing role kept its flags.
- `test_invitation`: `get_invitations` checks are lower bounds over all of tenant 1; "phase_code and
  condition_code" reads `limit 1` without `order by`.
- `test_audit_actions`: "the failure is journaled" takes the newest 24004 row, not the step's.
- `test_language_translation`: lower bounds everywhere; "ordered by logical_order" checks only that the
  first code isn't null; the FK and error-function checks only look at the catalog.
- `test_provider_crud`: update/ensure never check that the stored name changed or stayed.
- `test_cross_tenant_access`: get_perm_sets setup links an arbitrary permission (`limit 1`).

## Test infrastructure

- **Shared fixture builders.** Setups repeat the same steps (tenant as user 1, users in a loop,
  `unsecure.create_perm_set`, `assign_permission_as_system`). Add builders in `tests/shared/`
  (`new_tenant`, `new_user`, `grant`, storing ids in ctx) and use them in the user-1 pass.
- **Parallel runs on one database can deadlock** (seen twice while converting suites with parallel
  agents). Normal `runTests` is sequential; only matters for parallel tooling.
