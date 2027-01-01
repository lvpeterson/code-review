# Ruby dependencies and coverage (plan 4 of 4)

Spec: `docs/superpowers/specs/2026-11-17-ruby-design.md` (Dependencies, Entry points, Testing). Two pieces, each mergeable alone:

- **4a (this branch): dependencies and entry points.**
- **4b: the every-category coverage test and the final README table.** Last, because it is true only when plans 2 and 3 are in.

## 4a
`engine/deps.py`: `read_gemfile(project) -> Gemfile` (sources, gems with requirement, options, groups, line; `gemspec`, `eval_gemfile`,
`path` / `git` / `group` / `source` / `platforms` blocks) and `read_lock(root) -> Lock` (GEM / GIT / PATH specs, remotes, dependencies, ruby, line).
A Gemfile with code the reader cannot follow gets a gap, and rules that depend on the unread part are REVIEW. Only the application's own Gemfile
counts: not one in a test, example, vendored gem or template folder. `gems.rb` / `gems.locked` work the same.

`engine/data/rb_advisories.json`: well-known advisories with id, gem, affected ranges per release line, severity and one line of text. Each entry
is checked against the public advisory before it goes in; an entry that cannot be checked is left out. The README says that this is a short list and
that `--sca` does the full matching.

| Rule | Certain | REVIEW |
|---|---|---|
| SCA-001 | locked version inside an affected range | no lockfile, and every version the requirement allows is affected |
| SCA-002 | locked version past its published end of life at the date in the table | version known only from a requirement |
| SCA-003 | `http://` source; `git:` over `http://` or `git://` | git gem without `ref:` / `tag:` when the lockfile does not pin a revision |
| SCA-004 | -- | application without a lockfile; a gem of the Gemfile missing from it. A gem library (gemspec) is not reported |
| SCA-005 | two global `source` lines | -- |

A development- or test-only gem is REVIEW with that reason. End-of-life dates sit in one dated table; the finding says the date.

`engine/entry_points.py`: ActiveJob, Sidekiq, Resque `perform`, rake tasks, ActionCable channel actions, ActionMailbox `process`, GraphQL root types.
They are listed as `EntryPoint`s, with no finding.

The `deps` framework result (`deps_analyzer.py`) runs whenever Ruby is detected, has no routes, and reports each finding once.

Steps, tests first: the two readers; version comparison (pre-releases, platforms, `~>`); each rule with a harmless look-alike;
entry points; the analyzer, OWASP mapping and both README tables.
