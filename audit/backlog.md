# Backlog

Open items not yet scheduled into an update script or a test pass. Each item says where it was found.
Close an item by striking it through with the commit or version that fixed it.

Source of the first batch: the test rework onto debee 1.5 (2026-12-05, commits `5f188e7`, `bd2d5b3`,
`d121a3f`). That rework changed style only, so everything below is still as described.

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
- `test_cross_tenant_access`: get_perm_sets setup links an arbitrary permission (`limit 1`).

## Test infrastructure

- **Shared fixture builders.** Setups repeat the same steps (tenant as user 1, users in a loop,
  `unsecure.create_perm_set`, `assign_permission_as_system`). Add builders in `tests/shared/`
  (`new_tenant`, `new_user`, `grant`, storing ids in ctx) and use them in the user-1 pass.
- **Parallel runs on one database can deadlock** (seen twice while converting suites with parallel
  agents). Normal `runTests` is sequential; only matters for parallel tooling.
