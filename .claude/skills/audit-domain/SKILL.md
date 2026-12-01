---
name: audit-domain
description: Audit one domain of the permission model (registration, authentication, groups, permissions, tenancy, API keys, resource access, cross-cutting) against its spec in audit/spec/, writing findings to audit/findings/. Use when asked to analyze, audit or find bugs and missing tests in a domain of this repo.
---

# Audit a domain of the permission model

Input: a domain number and name (see `audit/README.md`). Output: `audit/findings/NN-<domain>.md`.
**This pass is read-only.** Do not edit SQL, tests or the spec. Don't run anything against the
database that changes data.

## 1. Load context
1. Read `audit/README.md` for the finding template and the severity guide.
2. Read `audit/spec/NN-<domain>.md`. Invariants still marked **[confirm]** are unverified
   intent. Check them, but if code and spec disagree on one of them, report it as an
   **open question**, not a bug.
3. Read the `audit/coverage.md` rows for this domain's functions.
4. Find each function's current definition through `db-objects.md` (the *Last File* column).
   Later update scripts (`048+`) override the baseline (`010`-`047`). Always read the latest
   definition.

## 2. Trace each flow
For every flow in the spec, follow the call chain all the way down (`auth.*` -> `internal.*` ->
`unsecure.*` -> tables -> triggers). Note each table written, each cache touched, and each event
or journal entry created. Triggers in `033_triggers_cache_and_notify.sql` and
`017_functions_triggers.sql` are part of the flow.

## 3. Check every invariant
For each invariant `I-NN-xx`: does the code enforce it on **every** path, including overloads,
`*_as_system` variants, `ensure_*` variants and bulk functions? Write down how it is enforced, or
where it is not.

## 4. Look for these weak spots in particular
- **Tenant scoping**: an id parameter (group, perm set, assignment, user, key, resource) that is
  never checked against `_tenant_id`; a caller tenant used where the target tenant was meant;
  `_tenant_id = 1` granting more than `read_all_*` should.
- **Permission check missing or wrong** in `auth.*`/`public.*`: the wrong permission code, a check
  done after the side effect, a `_throw_err := false` result that is ignored.
- **User-1 shortcut**: any logic that only "works" because tests run as user 1.
- **State not honoured**: a disabled, locked, deleted or soft-deleted user, identity, group,
  tenant, provider or key still counts somewhere (cache, membership, login, search).
- **Cache**: a write path that changes effective permissions without invalidating
  `user_permission_cache`; invalidation that is too narrow (one tenant instead of all, one user
  instead of a group's members); expiry logic.
- **Identity / provider**: the last-used identity not being what drives membership; provider
  groups/roles of a disabled identity or provider still counting; matching that is
  case-sensitive or not trimmed.
- **Null and empty input**: `null` vs `'{}'` arrays, empty strings, a `null` tenant meaning "all".
- **Concurrency**: check-then-insert without a unique constraint or `on conflict`; two
  concurrent `ensure_*` calls; a cache rebuild racing with invalidation.
- **Audit**: a security-relevant change with no `user_event`/journal entry, or one with the wrong
  actor or tenant.
- **Contract**: `returns setof <table>`, extension types on `auth`/`public`, wrong `__` naming
  (CLAUDE.md conventions). Low severity, but list them.
- **Performance suspects** (severity `perf`): per-row function calls in search, missing indexes on
  filter/join columns, full cache rebuilds, unbounded recursion over ltree or groups, `count(*)`
  over large tables. These seed the performance phase.

## 5. Check tests
Read the existing test suites for this domain. For each invariant, record whether a test
actually checks it. Watch for tests that run as user 1, tests that only check row counts, and
tests with no second tenant. An invariant with no real test is itself a finding (severity matches
what the invariant protects; title starts with "Untested:").

## 6. Write the findings file
`audit/findings/NN-<domain>.md`:
1. Summary: counts by severity, plus the 3-5 most important findings in one line each.
2. Invariant coverage table: `| Invariant | Enforced in code | Tested by | Finding |`.
3. Findings, using the template from `audit/README.md`, most severe first, numbered `F-NN-001`...
   Each finding needs a **concrete scenario** and a **proposed test** written as steps and an
   assertion. Without both it is not a finding; put it under open questions.
4. Open questions for the owner (spec gaps, conflicts between spec and code on **[confirm]** rules).

Be precise rather than exhaustive: a wrong finding costs the verify pass more than a missed
low-severity one. Quote `file:line` for every claim about the code.
