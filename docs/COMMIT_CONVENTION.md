# Commit convention

Conventional Commits, one logical change per commit.

    feat(scope):     new capability
    fix(scope):      bug fix
    refactor(scope): behaviour-preserving change
    test(scope):     tests only
    docs(scope):     documentation
    chore(scope):    tooling, deps, CI

Scopes used in this repo: `db`, `migrations`, `warehouse`, `mcp`,
`agent`, `a2a`, `evals`, `ci`, `docs`.

## Why granular commits

Reviewers read history. A repo whose entire contents arrive in one
commit tells them nothing about how the author works. Small commits
show sequencing, show what was tried, and make `git bisect` possible
when an eval score regresses.

## Rule

Every commit must leave the repo in a state where `make check` passes.
