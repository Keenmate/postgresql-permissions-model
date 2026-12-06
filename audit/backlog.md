# Backlog

Open items not yet scheduled into an update script or a test pass. Each item says where it was found.
Close an item by striking it through with the commit or version that fixed it.

Source of the first batch: the test rework onto debee 1.5 (2026-12-05, commits `5f188e7`, `bd2d5b3`,
`d121a3f`; the other groups 2026-12-06). That rework changed style only, so everything below is still as described.

## Architecture review

- **A-01 Review the whole model against the SharePoint concept** (the user, 2026-12-06). D-20 settled one
  piece: a tenant admin ("site collection admin") controls only what happens inside their tenant, while
  everything global about a user (MFA, identities, other tenants, lockout) belongs to tenant 1. Go through
  the overall architecture once more and check every role and function against that model:
  - **Roles:** system admin (tenant 1), platform support (platform groups), tenant owner, tenant admin and
    custom sets, group owner, member, self, service users. What each one may see and do, inside and outside
    its tenant.
  - **Scope of each object:** global (users, identities, providers, permission tree, blacklist, user events)
    versus tenant-owned (groups, perm sets, assignments, API keys, invitations, resources, templates,
    actions).
  - **Every `auth.*` / `public.*` function:** where its permission is checked (`_tenant_id`, tenant 1 or
    self) and whether the target belongs to that tenant. The open items B-11, B-13, B-16, B-23 and B-24 are
    instances of this question.
  - **Output:** a short role/scope matrix in `audit/` (or the docs repo), the deviations found, and then
    the fixes.

## Product bugs

- **B-01 Owner journal entries carry ids where names belong.** `auth.create_owner`
  (`070_update_permissions_v2-23.sql:1669`) writes event 11010 with `username` = the user id and
  `tenant_title` = the tenant id, so the message renders as `User "1088" was added to tenant "1026"`.
  `auth.create_tenant` (`071_update_permissions_v2-24.sql`, initial owner) puts the owner id in
  `username` as well. Owner changes are also logged as `tenant_user_added` (11010) rather than an owner
  event. Found by `test_ownership` (only asserts `action`).
- **B-02 Invalid group title reported as group id 0.** In `test_ensure_functions/004` the "invalid
  title" case gets 33011 "User group (group id: 0) does not exist": `auth.ensure_user_group_mappings`
  calls `error.raise_52171(0)` instead of naming the title (the test input is right). Known issue in 004.
- **B-03 `auth.get_user_data` checks `users.get_data` in `_tenant_id`** (`020_functions_auth_user.sql:637`),
  while `update_user_data` checks tenant 1. Under D-20 user data is global, so a tenant-B reader reads any
  user, also one outside B. Fix: the permission in tenant 1, self free (`_tenant_id` of `update_user_data`
  is then dead). Known issue in `test_user_data` 003.
- **B-04 An expired token still validates once.** `auth.validate_token` (`025_functions_auth_token.sql:253`)
  checks only `token_state_code = 'valid'`, never `expires_at`; `unsecure.expire_tokens` runs at the end
  of `validate_token` / in `create_token`, i.e. after the lookup. A token past `expires_at` with no token
  call since passes validation. The lookup's user filter is a no-op (`(... = _target_user_id) or true`)
  and the `select into` has no `order by`; the 30003 wrong-user check after the lookup still catches it.
  Known issue in `test_tokens` 003 (through the API).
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

Found by the user-1 / weak-test pass (2026-12-06). All verified by reading the function.

**In the tests (debee 1.6):** a bug's case asserts the correct behaviour wrapped in
`pg_temp.known_issue('B-NN', ...)`, so it shows as KNOWN ISSUE and fails once fixed (then drop the
wrapper). Cases whose right outcome isn't defined yet (B-05, B-06 02000, B-21 codes: "to check"; B-07,
B-23, B-24: "decision pending") still assert today's behaviour with a `-- backlog B-NN` comment.

- ~~**B-09 Reads about a user don't check that the user belongs to the caller's tenant (cross-tenant
  read).**~~ Fixed in v2.27 (`074`, D-20). The permission was checked in the caller-supplied `_tenant_id`, the target user is never
  scoped, so tenant B's admin reads a tenant-A user:
  `auth.get_user_identity` / `get_user_identity_by_email` (`020:409` / `:434`, identity incl. provider
  groups/roles and `user_data`), `get_user_last_selected_tenant` (`023:348`, tenant A's code),
  `get_user_preferences` (`020:918`), `get_users_groups_and_permissions` (`022:790`; it rebuilds for every
  tenant, `070:700-713`), `get_user_available_tenants` (`070:406`), `auth.get_mfa_status` (`038:219`).
  Expected: 32001 / no row, or the permission in tenant 1 (v2.9 for global user state).
- ~~**B-10 `auth.get_effective_group_permissions` is not tenant-scoped**~~ Fixed in v2.27 (`022:154` ->
  `unsecure.get_effective_group_permissions` `019:688`; spec 04 OQ-18). Tenant B's admin passing
  `_tenant_id = B` with A's group id gets A's group permissions. Expected 33011 like
  `get_assigned_group_permissions` (`070:1742`, `validate_user_group_access`).
- **B-11 User events are not tenant-scoped** (spec 08 Q-02). `auth.user_event` has no tenant column;
  `search_user_events` (`028:71`) computes the effective tenant and never applies it,
  `get_security_events` (`028:236`) and `get_user_audit_trail` (`028:125`) don't filter their user_event
  part. A tenant-B auditor reads tenant-A users' events and failed logins.
- ~~**B-12 `auth.*` functions with no permission check:**~~ Fixed in v2.27 (`get_tenant_by_id` still open, B-08): `auth.get_user_by_provider_oid` (`020:939`) and
  `auth.create_user_event` (`028:13`; anyone writes audit events for any user - the permission
  `authentication.create_auth_event` exists but nothing checks it). Same question as B-08 for
  `auth.get_tenant_by_id` (`023:46`).
- **B-13 Global objects checked in the caller's tenant instead of tenant 1:** `auth.search_blacklist`
  (`020:1150`; create/delete need tenant 1 since v2.9), `auth.create_service_user_info` (`020:268`;
  also: omitting `_display_name` fails on the raw NOT NULL, 23502), `auth.get_provider_users` (`024:252`,
  lists every user of the global provider; missed by v2.15).
- ~~**B-14 A tenant-B caller can spend a tenant-A user's MFA challenge.**~~ Fixed in v2.27 (both attempts in tenant 1). `auth.create_mfa_challenge_attempt`
  (`053:736`, check `:755`) checks `mfa.verify_mfa_challenge` in `_tenant_id`; a wrong code from B fails
  the token and raises the user's global `failed_login_count` (D-04). `create_user_login_attempt`
  (`053:488`) uses the same pattern - decide for the family. `create_mfa_challenge` is blocked from B only
  because its inner `create_token` checks tenant 1.
- ~~**B-15 A targeted read checks `read_all_*` in the target tenant, not tenant 1**~~ Fixed in v2.27
  (`internal.resolve_cross_tenant_access` `019:58-65`; spec 05 Q1, 08 Q-03). A tenant-1 admin with
  `read_all_*` / `search_all` in tenant 1 sees all tenants but gets 32001 for one tenant, and can't look
  up a soft-deleted tenant by id (`get_tenants`), which it needs to restore or purge.
- **B-16 `auth.update_tenant` checks `tenants.update_tenant` in the target tenant first**
  (`052:231`, checks `:239`, `:249`). A tenant-1 admin can't rename another tenant or change its code /
  `is_removable` (the v2.5 comment says those are guarded by tenant 1) without also holding the
  permission inside it.
- ~~**B-17 Outbound secrets are readable with a read permission.**~~ Fixed in v2.27. `get_outbound_api_key_secret` /
  `_by_id` (`026:638`, `:678`) pass `api_keys.search_all` as the cross-tenant permission, so a tenant-1
  caller with only `search_all` reads any tenant's secret without `api_keys.read_outbound_secret`.
- **B-18 `public.search_journal` denial fails with 42725** (`070:1134`, also `018:594`):
  `internal.throw_no_permission(_user_id, '<code>')` is ambiguous between `(bigint, text)` and
  `(bigint, text, integer default 1)` (`022:43`, `:53`), so a caller without
  `journal.read_global_journal` in tenant 1 gets "function is not unique" instead of 32001, and no audit
  record.
- **B-19 `auth.get_user_permissions` labels rows by whole-row `is not null`** (`022:441-442`), which is
  true only when every column is non-null: a perm-set assignment whose `source` is null comes back as
  `assignment`, and (by reading) group rows of manual members never get `user_group`. Test the key
  columns instead.
- **B-20 `auth.update_provider` journals updates that didn't happen** (`062:343`): an unknown provider id
  updates nothing, returns no row, still writes 16002 and upserts the name translation. Same pattern as
  B-06.
- **B-21 Raw or wrong error codes:** `delete_blacklist_user` (`056:851`) on a missing id raises 33018
  ("username is blacklisted") with a raw message; `public.delete_event_code` (`062:1810`) on a code the
  journal still uses fails on the raw FK (23503, was G-21); B-02's 33011 says "group id: 0" instead of
  naming the title (the test input is right).
- **B-22 `auth.search_api_keys` also returns outbound keys** (`026:110`, no `key_type = 'inbound'`
  filter; spec I-06-12 says inbound only).
- **B-23 Own MFA needs a permission (decide).** Enroll / confirm / disable need `mfa.*` in tenant 1 even
  for yourself (`056:538` ff.); D-04 recommended own MFA without a permission, v2.9 kept self-service
  only for password, identity link, profile and preferences. No seeded perm set but `system_admin`
  grants them.
- **B-24 Unlocking a group needs another permission than locking it (decide).** `unlock_user_group`
  (`070:1368`) checks `groups.update_group`, `lock_user_group` (`070:1335`) `groups.lock_group`.
- **B-25 Resource grants and roles accept another tenant's group.** `auth.assign_resource_access`
  (`035_functions_resource_access.sql:841`) and `auth.assign_resource_role`
  (`044_functions_resource_roles.sql:242`) don't check that `_user_group_id` is in `_tenant_id`
  (`deny_resource_access` does, 33011). Tenant B's admin stores a grant for tenant A's group, and since
  the group branch of `auth.tenant_memberships` (`070`) doesn't match the grant's tenant, that turns the
  members of a tenant-A picker group into tenant-A members. `test_resource_access` 012,
  `test_resource_roles` 008.
- **B-26 `auth.get_resource_role_assignments` takes no `_resource_path`** (`044:814`) and doesn't validate
  the identifier: it can't list one path's roles, and the empty id of a path type returns every path role
  assignment of that type in the tenant (`get_resource_grants` raises 35010 there).
  `test_resource_access_path` 011.
- **B-27 `auth.create_resource_role` on an existing code adds the new flags** (`062:636`, `:687-692`)
  while keeping the old title and type: a second "create" silently widens a role used in every tenant.
  `test_resource_roles`. (Also noted: `delete_resource_role` on a role with assignments cascades them
  away in every tenant, returns 1; tested as is.)
- **B-30 An invitation from tenant B adds the invitee to a tenant-A group.**
  `unsecure.validate_invitation_permissions_held` (`069_update_permissions_v2-22.sql:215`) checks only
  what the group grants (a group granting nothing passes), and `add_group_member` in
  `unsecure.execute_database_action` (`072_update_permissions_v2-25.sql:1240`) never checks the group's
  tenant. Action steps do (`validate_user_group_access`, `072:467`). Known issue in `test_invitation` 010.
- **B-35 Token functions check `tokens.*` in the caller's tenant.** `auth.create_token`,
  `validate_token`, `set_token_as_used`, `set_token_as_failed` (`025_functions_auth_token.sql:27, :105,
  :184, :262`); tokens are global, so a tenant-B service passing `_tenant_id := B` creates, validates and
  spends password-reset tokens of any user. Should be tenant 1 (D-20). `test_tokens` 002.
- **B-36 `auth.get_user_by_email_for_authentication` checks `authentication.get_data` in `_tenant_id`**
  (`053_update_permissions_v2-6.sql:432`): a tenant-B caller gets any user's password hash and salt.
  v2.27 moved the login attempt to tenant 1 but not this lookup. `test_auto_lockout` 004.
- **B-37 `auth.set_token_as_failed` journals the caller's id as `username`** in 15004 (`025:217`); the
  other token events log the token owner's username. `test_tokens` 001.
- **B-38 Used tokens can be failed (and failed ones used).** `set_token_as_used` / `set_token_as_failed`
  update by uid and token without a state filter (`025:122, :201`), so failing a used token turns it into
  `validation_failed`. `test_tokens` 001.
- Open question, no number: `unsecure.check_user_blacklist` matches an oid across all providers but a
  uid per provider (`test_user_blacklist` asserts it).

## Untested functions and paths

- ~~**G-01 `auth.delete_tenant` is not tested.**~~ Done in the user-1 pass. `test_group_members_and_delete_tenant` case 5 claims to,
  but calls `unsecure.delete_tenant` like case 4.
- ~~**G-02 `auth.get_tenant_owners` / `auth.get_group_owners`**~~ don't exist; removed from `test_ownership`'s
  description.
- ~~**G-03 Changing a tenant's `is_removable` and code**~~ Tested (`test_audit_tenancy` 004, `test_tenant_crud`); see B-16. (system admin) is named in `test_audit_tenancy`
  case 4 but not tested.
- **G-04 The `tenant_created` notification** is only checked for the trigger existing
  (`test_audit_tenant_templates`), never for a notification being sent.
- ~~**G-05 `ensure_*` idempotency**~~ Done. (`test_ensure_functions`) counts rows only; nothing checks that
  existing rows are left unchanged.
- ~~**G-06 No denied caller for the blacklist**~~ Done. (`create_blacklist_user`, `delete_blacklist_user`,
  `search_blacklist`): no user without the permission, none holding it only outside tenant 1. Deleting
  a blacklist id that doesn't exist and oid matching per provider are untested too.
- ~~**G-07 "In tenant 1" is not tested**~~ Done. for `update_user_data` (`test_user_data`; `ensure_user_info` done): the denied caller has no permissions at all, never the
  permission in another tenant only.
- ~~**G-08 `get_user_data` success path**~~ Done (setter in `test_audit_and_user_ops`). (a user with `users.get_data` reading someone else) and the
  setter of the last selected tenant (tests set the column by `update`) are not tested.
- ~~**G-09 `auth.has_permission` for a disabled or locked user**~~ Done. is never called
  (`test_disabled_locked_users` only tests `unsecure.recalculate_user_permissions`); nor what
  `enable_user` / `unlock_user` do to the cache.
- **G-11 Tokens:** (denied callers, `set_token_as_failed_by_token`, 15002 done; see B-35, B-37, B-38) no caller without `tokens.*`, `set_token_as_failed_by_token` never called, the 15002
  journal entry not checked, a duplicate token value for the same target user goes through silently
  (earlier token invalidated first) - intended?
- **G-12 MFA:** (token reuse, recovery-code reuse, expired and wrong-type tokens done) the 5th MFA failure's `user_auto_locked` event and lock
  length are not checked (`test_audit_authentication` 8).
- ~~**G-13 Lockout:**~~ Done (window edge, 24h decay, counts while locked). "attempts while locked don't count" never checks `failed_login_count`; window edge and
  the 24h decay are not tested (`test_auto_lockout`); `update_sys_param` permission path is now tested.
- **G-14 Groups:** (system group delete, hybrid/internal with real mappings and members done) a mapping still adding a user after v2.20 (`test_audit_default_groups`,
  whose "owner marks B Everyone default" block never runs since the column is gone).
- **G-15 Platform groups:** a tenant-1 user with only `platform.read_platform_objects`, and who may call
  `update_tenant_platform_access`, are not tested; the 32001 denials don't check that nothing changed.
- **G-16 Group sync:** `groups.sync_members` held outside tenant 1 is never tried; "alice claims the user
  the sync created" checks only the outcome, not the user id.
- ~~**G-17 Resource access:**~~ Done (B-25..B-27). permission denials for assign/deny/revoke (paths included) are never tried -
  every grant is made by a `system_admin`; `auth.delete_resource_role` only runs on a role without
  assignments (the cascade test deletes from `const.resource_role` directly); `test_audit_resource_access`
  inserts its fixtures into the tables, so only the read side is tested, and its one API deny runs as user 1.
- ~~**G-18 Invitations:**~~ Done (B-30). the inviter holds `system_admin` and `tenant_2` is never used, so permissions and
  cross-tenant scoping are untested; 005 "add_group_member condition evaluated" is always `skipped`; 003's
  "added to group" can't fail (the target joined in 001).
- **G-19 Actions:** the disabled action is never checked on its own.
- **G-20 Global ops (`test_audit_global_ops`):** tenant-1 successes only check that nothing raised;
  resource roles and the tenant-B admin on event codes are not tested; `delete_language` targets a
  language that doesn't exist; description still says translations are validated against `_tenant_id`.
- ~~**G-21 Event codes:**~~ Done; the raw FK error is B-21. deleting a code still referenced by journal entries is never tried (the test
  deletes the journal rows first); "non-existent category" uses an out-of-range id too.
- **G-22 `test_setup_verification`** checks objects up to about v2.0 only (no rules, actions, templates,
  `platform.*`).
- **G-10 `test_audit_global_user_state` 002** only checks that the tenant-1 admin's and self-service
  calls don't raise; apart from the delete, nothing confirms they took effect. The tenant-1 admin never
  calls `verify_user_identity`, `update_user_preferences` or `disable_mfa`.

## Suites that call as user 1 / weak tests

Done in the user-1 / weak-test pass (2026-12-06): the 23 suites listed here before now call as
`pg_temp.new_admin` users holding exactly the permissions they need, with a caller without the permission
and a tenant-B admin per function family, and every weak-test note was fixed (exact values, returned
columns, correlation filters, no chains, no `on conflict` leftovers). User 1 stays only where a case tests
the shortcut on purpose (commented) and in setup steps. The leftovers (resource and invitation suites
  on `system_admin`, `test_ensure_functions` 005-010 blocks, a can't-fail case in
  `test_audit_preprovisioning`, the last selected tenant set by `update`, and `test_user_data` /
  `test_tokens` / `test_auto_lockout`) were done in a second pass the same day.

## Test infrastructure

- ~~**Shared fixture builders.**~~ `tests/shared/fixtures.sql` (`198a28b`).
- **Test filters:** a term that is the exact name of a suite selects only that suite (`test_mfa` doesn't
  run `test_mfa_policy`); other terms are substring matches, `test_xxx/` or `test_xxx[_]` match nothing.
  Use groups (`@resources`) to run families.
- **Parallel runs on one database can deadlock** (seen twice while converting suites with parallel
  agents). Normal `runTests` is sequential; only matters for parallel tooling.
