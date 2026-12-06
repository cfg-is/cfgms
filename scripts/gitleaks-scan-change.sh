#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 Jordan Ritz
#
# gitleaks-scan-change.sh — the gitleaks half of `make security-precommit`.
# Scans a change for secrets: the staged index, and every commit in
# <merge-base>..HEAD when a merge base other than HEAD is given.
#
# Usage: scripts/gitleaks-scan-change.sh [<merge-base>]
#   <merge-base> is what `scripts/changed-files.sh --merge-base` printed (it may
#   be empty: then only the staged index is scanned).
#
# Both scans read `git log -p` output, so both see exactly the content git
# stores, whatever the candidate's .gitattributes says:
#   * --text           a path marked -diff (or `binary`), or a file holding a
#                      NUL byte, is diffed as text instead of "Binary files
#                      differ" with no content;
#   * --no-textconv    a diff=<driver> textconv cannot rewrite what is scanned;
#   * --no-ext-diff    neither can an external diff driver.
# The staged index is scanned as a temporary commit: `git write-tree` plus
# `git commit-tree` on top of HEAD, scanned as HEAD..<that commit>. It is the
# same diff `gitleaks protect --staged` reads, with the options above, and it
# keeps file paths, so the .gitleaks.toml path allowlists still apply. The
# commit is never referenced by a branch; git gc removes it.
#
# Configuration. Off the validator, gitleaks reads the working tree's
# .gitleaks.toml and .gitleaksignore (a developer's pre-commit). Under
# CFGMS_VALIDATOR=1 the change under test must not configure its own gate:
#   * .gitleaks.toml and .gitleaksignore are read from origin/<base> (base is
#     CFGMS_BASE_BRANCH, default develop). A missing or unreadable base
#     .gitleaks.toml fails the scan; a base with no .gitleaksignore means no
#     ignore entries.
#   * gitleaks is pointed at the git directory, not the working tree, because
#     it always also loads <source>/.gitleaksignore.
#   * inline `gitleaks:allow` comments are not honoured (--ignore-gitleaks-allow).
# A change to .gitleaks.toml therefore takes effect in the validator only once
# it is on the base branch.
#
# Exit codes: 0 = no secrets found; 1 = secrets found, or a scan could not run.

set -euo pipefail

merge_base="${1:-}"
[[ $# -le 1 ]] || { echo "gitleaks-scan-change.sh: usage: gitleaks-scan-change.sh [<merge-base>]" >&2; exit 1; }
# The merge base goes into --log-opts, which gitleaks splits on spaces: accept
# only a full object name.
if [[ -n "$merge_base" && ! "$merge_base" =~ ^[0-9a-f]{40}([0-9a-f]{24})?$ ]]; then
    echo "gitleaks-scan-change.sh: merge base \"${merge_base}\" is not a full commit id" >&2
    exit 1
fi

LOG_OPTS="--text --no-textconv --no-ext-diff --diff-merges=first-parent"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

gitleaks_args=(--redact --verbose)
source_dir="."

if [[ "${CFGMS_VALIDATOR:-}" == "1" ]]; then
    base="${CFGMS_BASE_BRANCH:-develop}"
    base_ref="refs/remotes/origin/${base}"
    if ! git rev-parse --verify --quiet "${base_ref}^{commit}" >/dev/null; then
        echo "❌ ${base_ref} does not exist; under CFGMS_VALIDATOR=1 the gitleaks config is read from it"
        exit 1
    fi
    if ! git cat-file blob "${base_ref}:.gitleaks.toml" >"$work/gitleaks.toml" 2>"$work/err" || [[ ! -s "$work/gitleaks.toml" ]]; then
        echo "❌ could not read .gitleaks.toml from ${base_ref}; under CFGMS_VALIDATOR=1 the change's own copy is not used"
        sed 's/^/   /' "$work/err"
        exit 1
    fi
    if ! ignore_entry=$(git ls-tree "$base_ref" -- .gitleaksignore); then
        echo "❌ could not list ${base_ref} to find its .gitleaksignore"
        exit 1
    fi
    if [[ -n "$ignore_entry" ]]; then
        git cat-file blob "${base_ref}:.gitleaksignore" >"$work/gitleaksignore" ||
            { echo "❌ could not read .gitleaksignore from ${base_ref}"; exit 1; }
    else
        : >"$work/gitleaksignore"
    fi
    gitleaks_args+=(--config "$work/gitleaks.toml" --gitleaks-ignore-path "$work/gitleaksignore" --ignore-gitleaks-allow)
    source_dir=$(git rev-parse --absolute-git-dir)
    echo "🔒 Validator: gitleaks config and ignore list read from ${base_ref}; the change's copies and gitleaks:allow comments are not used"
fi

leaks=0

echo "🔍 Running gitleaks on the staged index..."
if git diff --cached --quiet; then
    echo "ℹ️  Nothing staged"
else
    # write-tree fails on an unmerged index: that is a scan that could not run.
    if ! tree=$(git write-tree); then
        echo "❌ could not write the staged index as a tree (unresolved merge conflicts?)"
        exit 1
    fi
    ident=(-c user.name=security-precommit -c user.email=security-precommit@localhost.invalid)
    if head_sha=$(git rev-parse --verify --quiet 'HEAD^{commit}'); then
        staged=$(git "${ident[@]}" commit-tree --no-gpg-sign -p "$head_sha" -m "security-precommit: staged index" "$tree")
        range="${head_sha}..${staged}"
    else
        staged=$(git "${ident[@]}" commit-tree --no-gpg-sign -m "security-precommit: staged index" "$tree")
        range="$staged"
    fi
    gitleaks git "${gitleaks_args[@]}" --log-opts="$LOG_OPTS $range" "$source_dir" 2>&1 || leaks=1
fi

head_sha=$(git rev-parse --verify --quiet 'HEAD^{commit}' || true)
if [[ -n "$merge_base" && "$merge_base" != "$head_sha" ]]; then
    echo "🔍 Running gitleaks on commits ${merge_base}..HEAD (merge commits diffed against their first parent)..."
    gitleaks git "${gitleaks_args[@]}" --log-opts="$LOG_OPTS ${merge_base}..HEAD" "$source_dir" 2>&1 || leaks=1
fi

exit "$leaks"
