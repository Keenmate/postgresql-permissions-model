# Client library notes

Technical notes for the libraries that wrap this database model: `keen-auth-permissions` (Elixir)
today, and the planned C# library. These are notes for the people who write a client library, not
for application developers.

- **Sections are per database version.** Each one lists exactly what a library must change to
  support that version. Versions are `postgresql_permissionmodel` versions in `public.__version`,
  each shipped as one `NNN_update_permissions_v2-N.sql`.
- **Status:** each version section says whether `keen-auth-permissions` has adopted it.
- Every update script that changes a function signature, return shape, error behaviour or required
  permission adds a section here (see CLAUDE.md).

**Minimum database version:** a library checks `public.check_version('2.27', 'postgresql_permissionmodel')`
at startup (currently 2.27) and refuses to run against an older database. The versions below are not backward compatible.

---

## General contract (applies to all versions)

### Calling convention
- Every `auth.*` function takes the acting user and the correlation id first:
  `(_created_by|_updated_by|_deleted_by text, _user_id bigint, _correlation_id text, ...)`. Read
  functions omit the `*_by` argument.
- `_user_id` is the **acting** user, the one whose permission is checked. The user being acted on
  is `_target_user_id`.
- `_tenant_id integer default 1` is the caller's tenant for the permission check. Tenant 1 is the
  admin tenant.
- Return columns are `__`-prefixed (`__user_id`). Map them to idiomatic names in the library
  (`user_id`, `UserId`), but keep the mapping mechanical so the code can be generated.
- Parameters and return columns use only stock PostgreSQL types and `jsonb`; no extension types.
- **Never call user 1 at runtime.** It bypasses every check. Use the seeded service users below.

### Service users
The flows a library runs on behalf of an anonymous visitor go through seeded service users. Load
their ids once by username (`select user_id from auth.user_info where username = $1`); don't
hard-code the ids.

| Service user | Used for | Perm set |
|---|---|---|
| `svc_registrator` | `register_user`, tokens for registration | `svc_registrator_permissions` |
| `svc_authenticator` | Email login (steps 1 and 2), provider login, MFA challenge + attempt, token validation | `svc_authenticator_permissions` |
| `svc_token_manager` | Token create / validate / mark used | `svc_token_permissions` |
| `svc_api_gateway` | API-key validation | `svc_api_gateway_permissions` |

### Errors (exceptions)
- Errors are raised with a five-digit `SQLSTATE` equal to the error code (e.g. `33004`). Postgrex
  shows it as `%Postgrex.Error{postgres: %{pg_code: "33004"}}`; Npgsql as `PostgresException.SqlState`.
- Codes are listed in `error-codes.md`. Message templates are in `const.event_message`
  (`event_id`, `language_code`, `message_template`) for localized messages.
- Codes `52xxx` are legacy aliases that raise the matching `3xxxx` code. Map the `3xxxx` code.
- Map errors to typed results / exceptions **by code**, not by message text.

### Outcomes (since v2.6)
The authentication functions don't raise for **expected** results (wrong password, locked,
disabled, invalid code, expired key). They return a row with:

| Column | Type | Meaning |
|---|---|---|
| `__event_id` | integer | Code from `const.event_code`: a success event (10010, 10093, 10094, 14010) or an error code (33001, 33004, …) |
| `__outcome_code` | text | The `const.event_code.code` for `__event_id` (`user_logged_in`, `err_user_locked`, …) |
| `__user_event_id` | bigint | The `auth.user_event` row this call wrote (audit link). Null if user events are stored as notify-only |

Library rules:
1. **Switch on `__event_id`.** It's the stable contract, and the numbers equal the SQLSTATEs the
   functions raised before v2.6, so existing error mappings can be reused.
2. **Do not roll back on a failure outcome.** The row the function wrote (event, failure counter,
   lock, failed MFA token) must commit, or the lockout stops working. Call these functions outside
   an explicit transaction (autocommit), or commit before turning the outcome into an error. Never
   call them inside a transaction that is rolled back because the login failed.
3. **One generic message for the end user.** Map every failure to "invalid credentials", except
   33004 (locked), which may say "locked until `__locked_until`". 33001 is returned for an unknown
   user *and* a wrong password on purpose (no account enumeration).
4. Exceptions still mean faults: the service user lacks a permission (32001), bad arguments, the
   provider is not active, a blacklisted identity. Surface them as errors, not as login failures.

---

## v2.27 — what a tenant admin may read about a user (`074`)

**Status in keen-auth-permissions: not adopted.**

No signature or return-shape changes; only who may call what.

- **Now needs the permission in tenant 1** (whatever `_tenant_id` is passed), reading yourself stays free
  where marked:
  - `auth.get_user_identity` - `users.get_user_identity` (self free)
  - `auth.get_user_identity_by_email` - `users.get_user_identity`
  - `auth.get_user_by_provider_oid` - `users.get_user_identity` (**was not checked at all**)
  - `auth.get_mfa_status` - `mfa.get_mfa_status` (self free, new)
  - `auth.get_user_available_tenants` - `users.get_available_tenants` (self free)
  - `auth.get_user_last_selected_tenant`, `auth.get_user_preferences` - `users.get_data` (self free)
  - `auth.create_user_login_attempt` - `authentication.create_user_login_attempt`
  - `auth.create_mfa_challenge_attempt` - `mfa.verify_mfa_challenge`
  - `auth.create_user_event` about another user - `authentication.create_auth_event` (**was not checked**;
    an event about yourself, or with no target, stays free). `svc_authenticator` holds it.
- **`auth.get_users_groups_and_permissions`** with `_tenant_id <> 1`: 33001 for a user who is no member of
  that tenant, and only that tenant's row. With `_tenant_id = 1` (the login path) unchanged.
- **`auth.get_effective_group_permissions`**: 33011 for a group outside `_tenant_id`.
- **Outbound secrets** (`auth.get_outbound_api_key_secret`, `_by_id`) from tenant 1 need
  `api_keys.read_outbound_secret` in tenant 1 as well as `api_keys.search_all`.
- **Targeted reads** (`_tenant_id = 1` with `_target_tenant_id`) check the read-all permission in tenant 1;
  callers no longer need it inside the target tenant.
- The seeded service users are unaffected: `svc_authenticator` holds all of the above in tenant 1.

---

## v2.26 — tenant owners above tenant admins (`073`)

**Status in keen-auth-permissions: not adopted.**

- **Behaviour:** outside tenant 1, assigning or unassigning `tenant_admin` (to a user or a group), adding or
  removing members of a group that carries it, mapping to such a group, and editing the set itself need an
  active tenant owner (or user 1); others get 32010 with `tenant_admin (tenant owners only)` in the list.
- **Perm set column:** `auth.perm_set.is_owner_only` (not yet in any return columns).
- **Permissions:** `tenant_admin` gains `groups.*` and loses `tenants.assign_owner` (owner appointment by a
  tenant admin is now 32001).
- **Fix:** `auth.delete_user_group` works for groups with mappings.

---

## v2.25 — actions (`072`)

**Status in keen-auth-permissions: not adopted.**

- **Login and registration run actions.** No signature changes, but `auth.register_user`,
  `auth.ensure_user_from_provider`, `auth.ensure_user_info`, `auth.ensure_groups_and_permissions`,
  `auth.create_user_login_attempt` and `auth.delete_user_info` may now add memberships and assignments
  and create pending backend steps. On_entry runs in `ensure_groups_and_permissions`, so a provider login
  must still call it after `ensure_user_from_provider`.
- **The worker for backend and external steps** (needs `actions.process_action_steps` in tenant 1;
  `svc_authenticator` has it). Listen for `action_steps_pending` on `permission_changes`, or poll:
  - `auth.get_pending_action_steps(_user_id, _correlation_id, _target_user_id default null)` →
    `__action_run_step_id, __action_run_id, __action_code, __tenant_id, __target_user_id, __step_type_code, __executor_code, __sequence, __payload`
    (`__tenant_id` null for platform actions; the payload is filled in and merged with the step type's schema)
  - `auth.complete_action_step(_updated_by, _user_id, _correlation_id, _action_run_step_id, _result_data jsonb default null)` → void
  - `auth.fail_action_step(_updated_by, _user_id, _correlation_id, _action_run_step_id, _error_message default null)` → void
  - 41001 unknown step, 41004 the step isn't waiting.
- **Managing** (tenant: `actions.create_action` / `update_action` / `delete_action` / `read_actions`;
  platform actions: `actions.manage_platform_actions` in tenant 1):
  - `auth.create_action(_created_by, _user_id, _correlation_id, _title, _event_code, _rule jsonb, _code default null, _description default null, _run_once_per_user default false, _sequence default 0, _is_platform default false, _tenant_id default 1)` → `__action_id`
  - `auth.update_action(_updated_by, _user_id, _correlation_id, _action_id, _title, _rule, _description default null, _run_once_per_user default false, _sequence default 0, _is_active default true, _tenant_id default 1)` → void (the event can't change)
  - `auth.delete_action(_deleted_by, _user_id, _correlation_id, _action_id, _tenant_id default 1)` → void
  - `auth.create_action_step(_created_by, _user_id, _correlation_id, _action_id, _step_type_code, _payload_template jsonb default '{}', _condition_code default 'always', _sequence default 0, _is_required default true, _tenant_id default 1)` → `__action_step_id`
  - `auth.update_action_step(_updated_by, _user_id, _correlation_id, _action_step_id, _payload_template, _condition_code default 'always', _sequence default 0, _is_required default true, _tenant_id default 1)` → void
  - `auth.delete_action_step(_deleted_by, _user_id, _correlation_id, _action_step_id, _tenant_id default 1)` → void
  - `auth.get_actions(_user_id, _correlation_id, _tenant_id default 1)` → `__action_id, __tenant_id, __code, __title, __description, __event_code, __rule, __run_once_per_user, __sequence, __is_active, __is_platform, __steps jsonb`
  - `auth.get_action_runs(_user_id, _correlation_id, _target_user_id default null, _action_id default null, _tenant_id default 1, _page_size default 100)` → `__action_run_id, __action_id, __action_code, __tenant_id, __user_id, __username, __event_code, __status_code, __extra_data, __created_at, __completed_at, __steps jsonb`
  - Events: `on_registration`, `on_entry`, `on_leave`. Platform actions take backend and external steps only.
- **New step types** in `const.invitation_action_type`: `remove_tenant_user`, `remove_group_member`,
  `unassign_perm_set`, `unassign_permission`.
- **Errors and events:** 41001 not found, 41002 code taken, 41003 invalid (unknown event, step type,
  condition or placeholder, a missing payload field, a database step in a platform action), 41004 step
  not waiting, 41005 a placeholder without a value (in the run log); 32010 when the author doesn't hold
  what a step hands out. Events 24001-24004.

---

## v2.24 — tenant templates (`071`)

**Status in keen-auth-permissions: not adopted.**

- **Changed signature:** `auth.create_tenant` gains `_template_code text default null` and
  `_extra_data jsonb default null` as its last parameters (the old function is dropped). Positional calls
  keep working. No code = the default template. Errors: 34009 unknown or inactive template, 34011 a
  placeholder without a value.
- **New functions** (all need `tenants.manage_tenant_templates` in tenant 1, the list
  `tenants.read_tenant_templates`):
  - `auth.create_tenant_template(_created_by, _user_id, _correlation_id, _title, _code default null, _description default null)` → `__tenant_template_id`
  - `auth.update_tenant_template(_updated_by, _user_id, _correlation_id, _tenant_template_id, _title, _description default null, _is_active default true)` → void
  - `auth.delete_tenant_template(_deleted_by, _user_id, _correlation_id, _tenant_template_id)` → void
  - `auth.create_tenant_template_group(_created_by, _user_id, _correlation_id, _tenant_template_id, _title, _perm_set_codes text[] default null, _code default null, _is_external default false, _is_assignable default true)` → `__tenant_template_group_id`
  - `auth.update_tenant_template_group(_updated_by, _user_id, _correlation_id, _tenant_template_group_id, _title, _perm_set_codes, _code, _is_external, _is_assignable)` → void (replaces every field)
  - `auth.delete_tenant_template_group(_deleted_by, _user_id, _correlation_id, _tenant_template_group_id)` → void
  - `auth.create_tenant_template_group_mapping(_created_by, _user_id, _correlation_id, _tenant_template_group_id, _provider_code default null, _mapped_object_id default null, _mapped_object_name default null, _mapped_role default null, _rule_id default null)` → `__tenant_template_group_mapping_id`. Either a provider with an object or role, or a global rule (34015).
  - `auth.delete_tenant_template_group_mapping(_deleted_by, _user_id, _correlation_id, _tenant_template_group_mapping_id)` → void
  - `auth.get_tenant_templates(_user_id, _correlation_id)` → `__tenant_template_id, __code, __title, __description, __is_active, __is_default, __groups jsonb`.
    `__groups` is an array of `{tenant_template_group_id, code, title, is_external, is_assignable, is_system, perm_set_codes, mappings: [{tenant_template_group_mapping_id, provider_code, mapped_object_id, mapped_object_name, mapped_role, rule_id, rule_code}]}`.
- **Placeholders** (group title and code, mapping values): `{tenant.id}`, `{tenant.code}`, `{data.<path>}`
  read from `_extra_data`; anything else is refused on save (34012).
- **Notification:** `tenant_created` on the `permission_changes` channel (`detail`: `uuid`, `code`).
- **Errors and events:** 34009-34015, events 11013-11015. Putting a perm set into a template needs its
  permissions in tenant 1 (32010). `auth.delete_rule` raises 40003 for a global rule a template uses.

---

## v2.23 — platform groups (`070`)

**Status in keen-auth-permissions: not adopted.**

- **New functions:**
  - `auth.create_platform_group(_created_by, _user_id, _correlation_id, _title, _is_for_all_tenants default false, _scope_tenant_ids integer[] default null)` → `__user_group_id`. The group is created in tenant 1.
  - `auth.update_platform_group_scope(_updated_by, _user_id, _correlation_id, _user_group_id, _is_for_all_tenants, _scope_tenant_ids)` → void. Replaces the scope.
  - `auth.get_platform_groups(_user_id, _correlation_id)` → `__user_group_id, __code, __title, __is_active, __is_for_all_tenants, __scope_tenant_ids integer[], __member_count`.
  - `auth.update_tenant_platform_access(_updated_by, _user_id, _correlation_id, _target_tenant_id, _allows_platform_access)` → void.
  - All four need `platform.manage_platform_objects` (or `read_platform_objects` for the list) in tenant 1.
- **Members, mappings, rule mappings and perm sets** of a platform group use the ordinary group functions
  with `_tenant_id` 1. For a platform group they also need `platform.manage_platform_objects` (reads:
  `platform.read_platform_objects`) in tenant 1, otherwise 32001.
- **Changed return columns:** `auth.get_user_available_tenants` gains `__is_platform_access boolean`
  (last column). Show those tenants as "platform access"; the user may select them.
- **Journal:** entries a platform member causes in a tenant they aren't a member of have `__created_by`
  "Platform support" and `__user_id` null. `public.search_journal` called with `_tenant_id` 1 by a
  holder of `platform.read_platform_objects` returns the person instead.
- **Lists:** group searches and tenant group lists in tenant 1 leave platform groups out for callers
  without `platform.read_platform_objects`.
- **Errors and events:** 33027 not a platform group; events 13040 `platform_group_scope_updated`,
  11012 `tenant_platform_access_updated`.

---

## v2.22 — no privilege escalation (`069`)

**Status in keen-auth-permissions: not adopted.** No signatures change.

- **New error 32010** (`err_permission_not_held`): the caller would give out or take away permissions
  they don't hold in the tenant. The message lists the missing permission codes. Raised by
  `assign_permission`, `unassign_permission`, `create_perm_set`, `create_perm_set_permissions`,
  `delete_perm_set_permissions`, `update_perm_set` (switching `is_assignable`), `ensure_perm_sets`,
  `create_user_group_member`, `delete_user_group_member`, `create_user_group_mapping`,
  `create_user_group_rule_mapping`, `delete_user_group_mapping`, `ensure_user_group_mapping(s)`,
  `update_rule`, `create_api_key`, `assign_api_key_permissions`, `unassign_api_key_permissions`,
  `create_invitation`, `create_invitation_from_template`, `create_owner` and `delete_owner`.
- **Admin UIs** should offer only what the admin holds: compare a perm set's or group's permissions
  with the admin's own (`auth.get_users_groups_and_permissions` / the permission cache). Tenant
  owners hold everything in their tenant; group owners may add members to their group anyway.
- **Behaviour change:** a tenant admin can no longer appoint tenant owners (they don't hold the whole
  `tenant_owner` perm set); a tenant owner can.

---

## v2.21 — rules, rule mappings and shared rules (`068`)

**Status in keen-auth-permissions: not adopted.**

- **New functions:**
  - `auth.create_rule(_created_by, _user_id, _correlation_id, _title, _rule jsonb, _description, _code, _is_global, _tenant_id)` → `__rule_id`. `_code` defaults to the code of the title.
  - `auth.update_rule(_updated_by, _user_id, _correlation_id, _rule_id, _title, _rule, _description, _tenant_id)` → `__rule_id`. The code doesn't change.
  - `auth.delete_rule(_deleted_by, _user_id, _correlation_id, _rule_id, _tenant_id)` → void.
  - `auth.get_rules(_user_id, _correlation_id, _tenant_id)` returns the tenant's rules and the global ones: `__rule_id, __tenant_id, __code, __title, __description, __rule, __is_global, __mapping_count` (the tenant's own mappings) plus the audit columns.
  - `auth.create_user_group_rule_mapping(_created_by, _user_id, _correlation_id, _user_group_id, _rule, _rule_id, _tenant_id)` → `__user_group_mapping_id, __user_group_id`. Pass exactly one of `_rule` / `_rule_id`. It needs `groups.create_mapping`. Delete it with `auth.delete_user_group_mapping`.
- **Changed return columns:** `auth.get_user_group_mappings` and `auth.search_user_group_mappings` gain
  `__rule_id integer, __rule jsonb` before `__total_items`. For rule mappings `__provider_code` is null,
  and `__rule` is the effective rule (inline or shared).
- **Permissions:** `rules.create_rule`, `rules.update_rule`, `rules.delete_rule`, `rules.read_rules` in
  the tenant. `rules.manage_global_rules` in tenant 1 (create / edit / delete any rule with
  `_is_global`).
- **Errors:**
  - 40001 invalid rule: the message says where, e.g. `rule.conditions[2]: unknown op "like"`. Show it to the admin.
  - 40002 rule not found (or not in the tenant).
  - 40003 rule in use.
  - 40004 code taken.
  - 33026 rule mapping on a synced group.
- **Membership type `rule`** appears in group member lists (`member_type_code`).
- **The rule format** for a rule editor UI: see `068_update_permissions_v2-21.sql` and the `const.rule_*` tables. Read the vocabulary from those tables rather than hard-coding it.

---

## v2.20 — default groups are removed (`067`)

**Status in keen-auth-permissions: not adopted.**

- **Removed functions:** `auth.assign_user_default_groups`. Drop the wrapper. The permission
  `users.add_to_default_groups` is gone too; `svc_registrator` no longer has it.
- **Changed signatures** (the `_is_default` parameter is gone; positional callers shift by one):
  - `auth.create_user_group(_created_by, _user_id, _correlation_id, _title, _is_assignable, _is_active, _is_external, _tenant_id, _source)`
  - `auth.update_user_group(_updated_by, _user_id, _correlation_id, _user_group_id, _title, _is_assignable, _is_active, _is_external, _tenant_id)`
- **Changed return columns** (the `__is_default` column is gone):
  - `auth.get_user_group_by_id`
  - `auth.search_user_groups`
  - `auth.ensure_user_groups` (an `is_default` key in the payload is ignored)
- **Behaviour:** login (`ensure_groups_and_permissions`, the permission rebuild) adds users to groups
  only through mappings now. An app that relied on "everyone joins group X" has no replacement
  until actions (D-13) land; add the members explicitly meanwhile.

---

## v2.19 — external group sync works (`066`)

**Status in keen-auth-permissions: not adopted.**

- **Both sync functions need `groups.sync_members` in tenant 1** (`svc_group_syncer` has it):
  `process_external_group_member_sync` and `process_external_group_member_sync_by_mapping`.
- **The full sync works now** and runs every mapping of every synced group (or of `_user_group_id`).
  Load `stage.external_group_member` for **every** mapping first: a mapping with nothing staged
  loses all its members.
- **Each run returns `__state_code` `created` / `updated` / `deleted`.** `deleted` means the
  membership was removed; the user still exists.
- **Synced groups (`is_synced`) are no longer touched by login.** Token groups and roles mapped to a
  synced group are ignored. Their members come from the sync only.
- **33025** when syncing a group that is not `is_synced`.
- **Tenant membership ignores groups that grant nothing.** `search_users`, `get_tenant_users`,
  `get_tenant_members`, `get_user_available_tenants` and `notify_tenant_users` no longer list users
  who are only on a picker list.

---

## v2.18 — pre-provisioned users (`065`)

**Status in keen-auth-permissions: not adopted.**

- **`auth.ensure_user_info` has a new last parameter, `_provider_oid text default null`.** The old
  8-parameter signature is dropped. Calls by name or with 8 positional arguments still work.
- **It needs `users.register_user` in tenant 1.** Only service accounts should call it, such as the
  invitation service or the group sync. End users get 32001.
- **Pre-provisioning, two ways:**
  - **By object id (preferred).** Pass `_provider_code` and `_provider_oid` (Azure: the object id from
    the directory). The identity is created right away. The first `ensure_user_from_provider` with that
    oid logs the user in as the pre-provisioned user and stores the uid.
  - **By username.** Pass `_provider_code` without an oid. The first `ensure_user_from_provider` of
    that provider with the same username claims the user, as long as the user has no identities yet.
    Other providers, users pre-provisioned without a provider, and users who have logged in before
    still get `err_username_already_exists` (33024).
- **Claim rule for the library:** `_username` passed to `ensure_user_from_provider` must be a value
  the provider verifies (Azure: UPN or `preferred_username` in a single-tenant app). Never use the
  `email` claim: in multi-tenant Azure apps it is editable and unverified, so anyone could claim a
  pre-provisioned account ("nOAuth").
- **33007** when `_provider_oid` is already linked to another user.
- **`ensure_groups_and_permissions` can be called several times in one transaction.**

---

## v2.17 — tenant membership is computed (`064`)

**Status in keen-auth-permissions: not adopted.**

- **`auth.tenant_user` is dropped.** Read membership from the new view
  `auth.tenant_memberships (tenant_id, user_id, source_code)`. A user can appear there once per source:
  `group`, `assignment`, `owner`, `resource_access`, `resource_role`.
- **Member lists include users without groups.**
  - `search_users` (tenant filter), `get_tenant_users`, `get_tenant_members` and
    `get_user_available_tenants` now also return users who belong through a direct grant, an owner
    row or a resource grant.
  - `__user_groups` is `{}` for them, and `__user_tenant_groups` is `'[]'`.
  - Members of disabled groups only no longer count.
- **`get_tenant_members` needs `tenants.get_users`** (`tenants.get_all_users` across tenants)
  instead of `tenants.get_tenants`.
- **`update_user_last_selected_tenant` checks that the target user is a member.** It raises 34001
  (was 34001 through the 52108 alias, checked on the caller).
- **The invitation action `add_tenant_user` adds the user to the tenant's `tenant_members` group.**
  It raises 34008 if the tenant has none.

---

## v2.16 — translations are global (`063`)

**Status in keen-auth-permissions: not adopted.** No signature changes. Behaviour changes:

- **Translation writes need the permission in tenant 1.** This covers `create_translation`,
  `update_translation`, `delete_translation` and `copy_translations`, and rows are stored in
  tenant 1 whatever `_tenant_id` you pass. Tenant-only translation managers now get 32001.
- **`copy_translations` ignores `_from_tenant_id` / `_to_tenant_id`.** It copies between languages
  of the global set.
- **`get_group_translations` and `search_translations` return the same global rows in every
  tenant.** Search still needs `translations.read_translations` in the caller's tenant.
- **This supersedes the v2.15 translation notes:** no 37002 / 34002 for tenant mismatches any more.

---

## v2.15 — global operations need the permission in tenant 1 (`062`)

**Status in keen-auth-permissions: not adopted.** No signature changes. Behaviour changes:

- **These functions check their permission in tenant 1, whatever `_tenant_id` you pass:**
  - permission tree: `create_permission`, `set_permission_as_assignable`, `ensure_permissions`;
  - providers: `create/update/delete/enable/disable_provider`, `ensure_provider`;
  - resource types and roles: `create/update_resource_type`, `create/update/delete_resource_role`
    and their `ensure_*` functions;
  - `create/update/delete_token_type`;
  - `create/update/delete_language`.

  Holders of these permissions only in another tenant now get 32001.
- **`auth.update_sys_param` needs `system.update_sys_params` in tenant 1.** It was user 1 only.
- **The `public` event category / code / message create and delete functions need
  `system.manage_event_codes` in tenant 1.** They had no check.

  Both new permissions are in `system_admin` and `full_admin`. Service users that seed event codes
  at startup need `system.manage_event_codes`.
- **Translations.**
  - `update_translation` / `delete_translation` raise 37002 for a translation of another tenant.
  - `copy_translations` raises 34002 unless `_to_tenant_id = _tenant_id`.

---

## v2.14 — inactive resource roles grant nothing (`061`)

**Status in keen-auth-permissions: not adopted.** No signature changes. A resource role with
`is_active = false` no longer grants its flags anywhere it is assigned. Switching it back on restores
them; the assignments are kept.

---

## v2.13 — resource access: deny wins, partial keys, one evaluation (`060`)

**Status in keen-auth-permissions: not adopted.** One signature addition, several behaviour changes:

- **A deny now wins everywhere.** A deny for the user or any of their groups on a resource or any
  ancestor (parent type or parent path) blocks the user, whatever grants exist below it. Apps that
  used a child grant to make an exception to a parent deny must remove the parent deny instead.
- **`auth.deny_resource_access(..., _resource_path, _user_group_id integer default null)`** can deny
  a group. Pass exactly one of `_target_user_id` / `_user_group_id`.
- **Partial keys grant again.** A grant on the doc type with only `{"proj": 2}` covers every doc of
  project 2.
- **Lists match single checks.** `filter_accessible_resources`, `get_resource_access_flags`, the
  matrix and `get_user_accessible_resources` now return exactly what `has_resource_access` allows.
  Lists will start showing child resources covered by a parent grant, and stop showing resources
  denied above them.
- **`get_resource_access_matrix` meaning.** For each type, it shows the flags that apply to every
  resource of that type under the asked resource. A grant on one folder no longer makes a type
  writable project-wide; ask the matrix for that folder instead.
- **`get_user_accessible_resources.__source`** is one comma-separated string of all sources per
  resource.

---

## v2.12 — ownership is a perm set, not a bypass (`059`)

**Status in keen-auth-permissions: not adopted.** No signature changes. Behaviour changes:

- **Tenant owners no longer pass every check.** They hold their tenant's `tenant_owner` perm set,
  which shows up in the permission cache, `get_users_groups_and_permissions` and so on. Its
  contents:
  - the tenant itself;
  - groups, mappings and members;
  - assignments and perm sets;
  - API keys and invitations;
  - MFA policies and resource grants;
  - user reads and the journal.

  Owners get 32001 for global or cross-tenant permissions they used to pass: creating tenants,
  providers, the permission tree, `*_all`, and global user state. An app that relied on "owner can
  do anything" must grant those permissions explicitly (in tenant 1 for global ones).
- **App-specific permissions.** If your app defines its own permissions that owners should hold, add
  them to the `tenant_owner` perm set. Changing tenant 1's set is the template for new tenants;
  existing tenants have their own copy.
- **A permission holder may now manage members of a group that has owners.** It used to get 52401.
  Group owners can still manage their group's members, but can no longer appoint other owners
  (32001).
- **Resource access.** Owners still see every resource of their tenant, but not while disabled,
  locked, or when the tenant is soft-deleted.

---

## v2.11 — invitations are accepted and rejected by uuid (`058`)

**Status in keen-auth-permissions: not adopted.** Signature change:

- **`auth.accept_invitation(_updated_by, _user_id, _correlation_id, _invitation_uuid uuid, _target_user_id, _request_context, _tenant_id)`**
  and **`auth.reject_invitation(_updated_by, _user_id, _correlation_id, _invitation_uuid uuid, _request_context, _tenant_id)`**
  take the invitation's `uuid` (returned as `__uuid` by `create_invitation` /
  `create_invitation_from_template`) in place of `_invitation_id`. The id-based versions are gone.
- **Put the uuid in the invitation link**, never the id. When the recipient follows the link, the
  backend passes that uuid on. Pass the invitation's tenant as `_tenant_id`; an unknown uuid, or one
  of another tenant, raises 39001.
- `revoke_invitation` and `get_invitation_actions` still take the id; they are admin operations.

---

## v2.10 — `get_invitations` and `get_api_key_permissions` scoping (`057`)

**Status in keen-auth-permissions: not adopted.** No signature changes. Behaviour changes:

- **`get_invitations` with `_tenant_id := 1` and a `_target_tenant_id`** now needs
  `invitations.get_all_invitations` in tenant 1. Previously it needed the permission in the target
  tenant.
- **`get_api_key_permissions` requires `api_keys.search` in `_tenant_id`.** Previously it
  effectively required `users.get_all_permissions` in tenant 1. It raises 30007 for a key of another
  tenant and returns only the key's assignments in `_tenant_id`. The `__user_group_member_id` /
  `__user_group_title` columns are always null, since API keys have no group memberships.

---

## v2.9 — global user state needs the permission in tenant 1 (`056`)

**Status in keen-auth-permissions: not adopted.** No signature changes. Behaviour changes:

- **Some user functions now check the permission in tenant 1, whatever `_tenant_id` you pass:**
  - `lock_user`, `unlock_user`, `enable_user`, `disable_user`, `delete_user_info`
  - `update_user_password`, `update_user_data`, `update_user_preferences`
  - `enable_user_identity`, `disable_user_identity`, `verify_user_identity`, `create_user_identity_link`
  - `enroll_mfa`, `confirm_mfa_enrollment`, `disable_mfa`, `reset_mfa`
  - `create_blacklist_user`, `delete_blacklist_user`

  A tenant admin who held `users.*` / `mfa.*` only in their own tenant now gets 32001. Grant these
  permissions in tenant 1 to whoever manages users: user-manager admins, and service users that
  enroll or confirm MFA on the user's behalf.
- **Hide these actions from tenant-only admins.** A UI that offers lock / disable / reset-MFA in a
  tenant's admin screen should drop them unless the caller holds the permission in tenant 1.
- **Self-service is unchanged.** Own password, own identity link, own profile data and preferences
  still need no permission.
- **`_tenant_id` is still accepted** and goes into the journal, so keep passing the current tenant.

---

## v2.8 — entities passed by id must belong to `_tenant_id` (`055`)

**Status in keen-auth-permissions: not adopted.** No signature changes. Behaviour changes:

- **Pass the entity's own tenant as `_tenant_id`.** Every function that takes a group, API key,
  invitation, invitation template or MFA policy id now raises *not found* when the entity belongs to
  another tenant:

  | Entity | Error raised on a mismatch |
  |---|---|
  | group | 33011 |
  | API key | 30007 (new) |
  | invitation | 39001 |
  | template | 39006 |
  | MFA policy | 38007 |

  - **Tenant-1 admins** who managed other tenants' entities while passing `_tenant_id := 1` now get
    *not found*. They must call with the entity's tenant and hold the permission there.
  - **Libraries** that defaulted `_tenant_id` to 1 for these calls must pass the current tenant.
- **Silent no-ops became errors.** These used to report success without changing anything on a
  mismatch, and now raise:
  - `update_user_group`;
  - enable / disable / lock / unlock / delete group;
  - `update_api_key`, `unassign_api_key_permissions`.

  `update_api_key_secret` used to return a secret that was never stored. Map these errors to
  "not found" in the UI.
- **Global templates and MFA policies.** Templates and policies with `tenant_id` null are managed
  with `_tenant_id := 1`; the permission is checked in tenant 1. Passing null to
  `create_mfa_policy`, `get_mfa_policies` or `create_invitation_template` checks tenant 1 too.
- **`has_permission(s)` with `_tenant_id := null` is denied** (32001, or `false`). It used to
  succeed if the user held the permission in any tenant.
- **Error 30007 `err_api_key_not_found`** is new; add it to the error mapping.

---

## v2.7 — disabled and deleted state removes access (`054`)

**Status in keen-auth-permissions: not adopted.** No signature changes. Behaviour changes:

- **`auth.has_permission(s)` with `_throw_err := false` never raises any more.** It returns `false`
  for an unknown, disabled or locked user, where it used to raise 33001 / 33003 / 33004 when the
  cache needed a rebuild. If the library relied on catching those to detect a disabled user, check
  the user's state explicitly instead. With `_throw_err := true` (the default) the codes are still
  raised: 33003 disabled, 33004 locked, 33001 unknown.
- **Permission checks inside a soft-deleted tenant are denied** (32001, or `false`), for owners too.
  An app that lets users keep working in a tenant after it was closed will now see 32001. Treat it
  like a revoked permission.
- **Access ends immediately, not after the cache expires.** Disabling a group, provider, identity
  or user, or soft-deleting a tenant, removes access at the next check. Libraries that cache
  permission results on their side should keep that cache short, or listen to the
  `pg_notify` channels, so they don't undo this.

---

## v2.6 — authentication outcomes (`053`)

**Status in keen-auth-permissions: not adopted.** Breaking.

### Removed functions
| Removed | Replacement |
|---|---|
| `auth.record_login_failure` | `auth.create_user_login_attempt` with `_is_credential_valid := false` |
| `auth.verify_user_by_email` | Two-step login below (hashes are compared in the app; the database can't compare salted hashes) |
| `auth.verify_mfa_challenge` | `auth.create_mfa_challenge_attempt` |
| `auth.validate_api_key` | `auth.create_api_key_validation_attempt` + `auth.has_permission` |

### Email + password login

```
1. auth.get_user_by_email_for_authentication(_user_id := svc_authenticator, _correlation_id, _email,
                                               _request_context, _tenant_id)
   -> 0 or 1 row:
      __user_id, __code, __uuid, __username, __email, __display_name, __provider,
      __can_login, __is_active, __is_locked, __locked_until, __is_identity_active,
      __password_hash, __password_salt        -- hash/salt only when the user may log in now
   Read only: writes no event, never raises for user state.

2. In the library:
      if row and row.password_hash is not null:  valid = hasher.verify(password, row.password_hash)
      else:                                       hasher.no_user_verify(); valid = null   -- constant time

3. auth.create_user_login_attempt(_created_by, _user_id := svc_authenticator, _correlation_id,
                                  _provider_code := 'email', _provider_uid := <email as typed>,
                                  _target_user_id := row?.user_id,      -- null when step 1 returned nothing
                                  _is_credential_valid := valid,        -- null when there was no hash to check
                                  _request_context, _tenant_id)
   -> __event_id, __outcome_code, __user_event_id, __failed_login_count, __max_failed_attempts, __locked_until
```

**Always call step 3**, including when step 1 returned no row or no hash. It's what records the
attempt and enforces the lockout.

| `__event_id` | `__outcome_code` | Library result |
|---|---|---|
| 10010 | `user_logged_in` | success, return the user from step 1 |
| 33001 | `err_user_not_found` | invalid credentials (unknown email *or* wrong password) |
| 33003 | `err_user_not_active` | invalid credentials (user disabled) |
| 33004 | `err_user_locked` | locked; `__locked_until` is set for a temporary lock and null for an admin lock |
| 33005 | `err_user_cannot_login` | invalid credentials (login disabled, e.g. service account) |
| 33008 | `err_identity_not_active` | invalid credentials (email identity disabled) |

`__failed_login_count` / `__max_failed_attempts` are for logging and metrics. Don't show them to
the user.

Elixir sketch:
```elixir
row = case db.auth_get_user_by_email_for_authentication(svc, corr, email, ctx) do
  {:ok, [row]} -> row
  {:ok, []}    -> nil
end
valid? = if row && row.password_hash, do: Pbkdf2.verify_pass(password, row.password_hash),
                                      else: (Pbkdf2.no_user_verify(); nil)
{:ok, [r]} = db.auth_create_user_login_attempt("svc_authenticator", svc, corr, "email", email,
                                               row && row.user_id, valid?, ctx)
case r.event_id do
  10010 -> {:ok, row}
  33004 -> {:error, {:locked, r.locked_until}}
  _     -> {:error, :invalid_credentials}
end
```

C# sketch:
```csharp
var row = await db.GetUserByEmailForAuthenticationAsync(svcId, corr, email, ctx);
bool? valid = row?.PasswordHash is { } hash ? hasher.Verify(password, hash) : NoUserVerify();
var r = await db.CreateUserLoginAttemptAsync("svc_authenticator", svcId, corr, "email", email,
                                             row?.UserId, valid, ctx);
return r.EventId switch {
    10010 => LoginResult.Success(row!),
    33004 => LoginResult.Locked(r.LockedUntil),
    _     => LoginResult.InvalidCredentials()
};
```

### Provider (SSO) login: `auth.ensure_user_from_provider`
- Same parameters as before.
- **New return columns** `__event_id`, `__outcome_code` and `__user_event_id`, after the user columns.
- On failure the **user columns are null**. Check `__event_id = 10010` before treating the user as
  logged in. Code that only read `__user_id` and relied on an exception for failures now treats a
  null user as success. **Update it.**
- Outcomes: 10010, 33003, 33004 (now also for locked users, which used to log in), 33005, 33008,
  **33024** `err_username_already_exists`. The last one means a first login whose username belongs
  to another user. Offer an account-link flow (see v2.4); don't create a new account.
- Still raises (faults): 52101 (email provider not allowed here), inactive provider, 33019
  blacklisted identity, 33018 blacklisted username.
- Provider logins never count toward the lockout, but a locked user cannot log in.

### MFA: `auth.create_mfa_challenge_attempt`
- Call as `svc_authenticator`. The step runs before the user is logged in. Since v2.6 that service
  user holds `mfa.create_mfa_challenge`, `mfa.verify_mfa_challenge` and `tokens.create_token`.
- Signature: `(_created_by, _user_id, _correlation_id, _target_user_id, _token_uid, _is_code_valid boolean, _recovery_code text default null, _request_context, _tenant_id)`.
  `_code_is_valid` was renamed to `_is_code_valid`.
- The library verifies the TOTP code itself (the secret never reaches the database) and passes
  `_is_code_valid`. A recovery code is passed as plain text and checked by the database.
- Returns `__event_id, __outcome_code, __user_event_id, __recovery_codes_remaining, __failed_login_count, __locked_until`.

| `__event_id` | Meaning | Library result |
|---|---|---|
| 10093 | `mfa_challenge_passed` | success |
| 10094 | `mfa_recovery_used` | success; warn the user when `__recovery_codes_remaining` is low |
| 38004 | `err_mfa_invalid_code` | invalid code. **The token is spent**: create a new challenge to retry |
| 33004 | `err_user_locked` | locked (MFA failures share the login lockout counter) |
| 33003 / 33005 | user disabled / cannot log in | invalid credentials |
| 30002 / 30003 / 30004 / 30005 | token invalid or expired / wrong user / already used / not found | restart the login |

### API keys: `auth.create_api_key_validation_attempt`
- Call as `svc_api_gateway`.
- Signature: `(_created_by, _user_id, _correlation_id, _api_key, _api_secret, _request_context, _tenant_id)`.
- Returns `__user_id, __username, __user_display_name, __event_id, __outcome_code, __user_event_id`.
  The user columns are null on failure.
- **Permissions are no longer returned** (`__permission_full_codes` is gone). Check them with
  `auth.has_permission(__user_id, _correlation_id, '<code>', _tenant_id, false)`, or load them with
  the regular permission functions. The old list ignored group membership and the cache.
- Outcomes:
  - 14010 `apikey_validated`
  - 30001 `err_api_key_invalid` (unknown key or wrong secret; not distinguished, on purpose)
  - **30006** `err_api_key_expired` (new)
  - 33003 / 33004 (technical user disabled / locked)
- Cache the validation result only briefly. Disabling the technical user, expiring the key or
  rotating the secret must take effect.

### Lockout
- Temporary and escalating. After `login_lockout.max_failed_attempts` (5) failures within
  `window_minutes` (15), the user is locked for the next step of `lockout_durations_minutes`
  (`15,60,240,960,1440`; the last step repeats). A successful login resets it; so do
  `lockout_reset_hours` (24) without a failure.
- The admin lock (`auth.lock_user` / `auth.unlock_user`, `__is_locked`) is separate and permanent.
  33004 with `__locked_until = null` means an admin lock.
- The settings are system parameters: update them with `auth.update_sys_param`. They cannot be
  deleted (31015), and invalid values are rejected (31016).

### Codegen checklist (db-gen models)
- **Drop:** `auth_record_login_failure`, `auth_verify_user_by_email`, `auth_verify_mfa_challenge`,
  `auth_validate_api_key`.
- **Regenerate** (return shape changed): `auth_get_user_by_email_for_authentication`,
  `auth_ensure_user_from_provider`.
- **Add:** `auth_create_user_login_attempt`, `auth_create_mfa_challenge_attempt`,
  `auth_create_api_key_validation_attempt`.

---

## v2.5 — tenant lifecycle scoping (`052`)

**Status in keen-auth-permissions: not adopted.** No signature changes. Behaviour changes callers must know:

- `auth.create_tenant`, `auth.restore_tenant` and `auth.purge_tenant` check their permission **in
  tenant 1**, whatever `_tenant_id` is passed. A tenant admin calling them from their own tenant
  gets 32001.
- `auth.delete_tenant`:
  - A tenant's own admin may soft-delete that tenant (call with `_tenant_id` = that tenant).
  - Deleting any other tenant needs `tenants.delete_tenant` in tenant 1.
  - A soft-deleted tenant can only be restored from tenant 1.
- `auth.update_tenant`: renaming stays with the tenant's admin. Changing `_is_removable` or `_code`
  also needs `tenants.update_tenant` in tenant 1 (otherwise 32001).
- The `tenant_admin` perm set no longer contains `create_tenant`, `purge_tenant` or any
  `get_all_*` / `read_all_*`. Admin UIs that offered "create tenant" or a cross-tenant view to
  tenant admins must hide them.

---

## v2.4 — no identity linking by username (`051`)

**Status in keen-auth-permissions: not adopted.**

- `auth.register_user` raises **33007** when the address is taken: an email identity exists, or
  any user has that username, including SSO-only users. Map it to "email already registered".
- A first provider login whose username belongs to another user is refused. Since v2.6 it is the
  outcome 33024 of `ensure_user_from_provider` (in v2.4–v2.5 it was a raised 33024).
- **Account linking is explicit:**
  ```
  auth.create_user_identity_link(_created_by, _user_id, _correlation_id, _target_user_id,
                                 _provider_code, _provider_uid, _provider_oid default null,
                                 _password_hash default null, _user_data jsonb default null,
                                 _request_context, _tenant_id)
  -> __user_identity_id, __user_id, __provider_code, __uid, __is_active, __is_verified
  ```
  - **Self-link** (`_user_id = _target_user_id`) needs no permission. Linking another user's
    account needs `users.create_user_identity_link`.
  - **The library must authenticate both sides before calling it:** the current session (the user
    is logged in) *and* the new identity (provider callback completed, or a password the user just
    set). The database cannot check either.
  - A linked **email** identity is created unverified. Run the email-verification flow
    (`auth.verify_user_identity`) before trusting the address.
  - Errors: 33007 (identity already used by anyone), 33001 / 33003 / 33004 / 33005 (target
    unknown / disabled / locked / service account), 32001.
- Suggested UX: on 33024 from a provider login, tell the user an account with that username exists
  and ask them to sign in with their existing method, then link the provider from their account
  settings.
