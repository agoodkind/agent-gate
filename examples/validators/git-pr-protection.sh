#!/usr/bin/env bash

# Pass --ttl-ms 3600000 to share one protection result across rules.
# The validator needs git, gh, agent-gate and flock on PATH.
set -euo pipefail

fail() {
    printf 'error: GitHub pull request protection lookup failed: %s\n' "$1" >&2
    exit 1
}

direct_work_applies() {
    local target_path="$1"
    local common_dir
    local configured_paths
    local direct_path

    if configured_paths="$(git -C "$target_path" config --type=path --get-all goodkind.directWorkPath)"; then
        :
    elif [[ "$?" -eq 1 ]]; then
        return 1
    else
        fail 'cannot read direct work exemptions'
    fi
    if ! common_dir="$(git -C "$target_path" rev-parse --path-format=absolute --git-common-dir)"; then
        fail 'cannot read the common Git directory'
    fi
    common_dir="$(cd "$common_dir" && pwd -P)"

    while IFS= read -r direct_path; do
        if [[ ! -d "$direct_path" ]]; then
            continue
        fi
        direct_path="$(cd "$direct_path" && pwd -P)"
        if [[ "$common_dir" == "$direct_path" || "$common_dir" == "$direct_path/"* ]]; then
            return 0
        fi
    done <<<"$configured_paths"

    return 1
}

main() {
    local ttl_ms=""
    local key
    local cached
    local lock_dir
    local directory_only=false
    local respect_ignore=false
    local target_path
    local requested_path
    local inside_work_tree
    local ignore_status
    local origin_url
    local repository
    local encoded_branch
    local protected
    local page_result
    local page_results
    local remote_names

    if [[ ${1:-} == --ttl-ms ]]; then
        if [[ ! ${2:-} =~ ^[1-9][0-9]*$ ]]; then
            fail 'provide a positive lifetime in milliseconds'
        fi
        ttl_ms="$2"
        shift 2
    fi

    while [[ "$#" -gt 0 ]]; do
        case "$1" in
            --dir-only)
                directory_only=true
                shift
                ;;
            --respect-ignore)
                respect_ignore=true
                shift
                ;;
            --)
                shift
                break
                ;;
            *) break ;;
        esac
    done
    if [[ "$#" -ne 1 || -z "$1" ]]; then
        fail 'provide one path, optionally after --dir-only or --respect-ignore.'
    fi
    target_path="$1"
    requested_path="$1"
    if [[ ! -d "$target_path" ]]; then
        if [[ "$directory_only" == true ]]; then
            printf '{"pr_protected":false}\n'
            return
        fi
        while [[ ! -d "$target_path" ]]; do
            target_path="$(dirname "$target_path")"
        done
    fi
    if [[ "$respect_ignore" == true ]]; then
        if ! inside_work_tree="$(git -C "$target_path" rev-parse --is-inside-work-tree)"; then
            fail "cannot inspect Git context for $target_path"
        fi
        case "$inside_work_tree" in
            true)
                if git -C "$target_path" check-ignore --quiet -- "$requested_path"; then
                    printf '{"pr_protected":false}\n'
                    return
                else
                    ignore_status="$?"
                    if [[ "$ignore_status" -ne 1 ]]; then
                        fail "cannot inspect Git ignore status for $requested_path"
                    fi
                fi
                ;;
            false) ;;
            *) fail "Git returned an invalid working-tree state for $target_path" ;;
        esac
    fi
    if direct_work_applies "$target_path"; then
        printf '{"pr_protected":false}\n'
        return
    fi
    if ! remote_names="$(git -C "$target_path" remote)"; then
        fail "cannot read Git remotes for $target_path"
    fi
    if [[ $'\n'"$remote_names"$'\n' != *$'\norigin\n'* ]]; then
        printf '{"pr_protected":false}\n'
        return
    fi
    if ! origin_url="$(git -C "$target_path" remote get-url origin)"; then
        fail "cannot read the origin URL for $target_path"
    fi
    case "$origin_url" in
        https://github.com/* | http://github.com/*)
            repository="${origin_url#*://github.com/}"
            ;;
        git@github.com:*)
            repository="${origin_url#git@github.com:}"
            ;;
        ssh://git@github.com/*)
            repository="${origin_url#ssh://git@github.com/}"
            ;;
        *)
            printf '{"pr_protected":false}\n'
            return
            ;;
    esac
    repository="${repository%/}"
    repository="${repository%.git}"
    if [[ ! "$repository" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
        fail "invalid GitHub repository in origin"
    fi
    if [[ -n "$ttl_ms" ]]; then
        key="$(tr '[:upper:]' '[:lower:]' <<<"github.com/$repository")"
        lock_dir="${XDG_CACHE_HOME:-$HOME/.cache}/agent-gate/github-protection"
        mkdir -p -m 700 "$lock_dir"
        exec 9>"$lock_dir/${key//\//_}.lock"
        flock -x 9
        cached="$(agent-gate kv get github-protection "$key")"
        case "$cached" in
            true|false)
                printf '{"pr_protected":%s}\n' "$cached"
                return
                ;;
            '(nil)') ;;
            *) fail "invalid cache entry for $key" ;;
        esac
    fi

    if ! encoded_branch="$(gh repo view "github.com/$repository" --json defaultBranchRef --jq '.defaultBranchRef.name | select(type == "string" and length > 0) | @uri')"; then
        fail "cannot read the default branch of $repository"
    fi
    if [[ -z "$encoded_branch" ]]; then
        fail "GitHub did not return a default branch for $repository"
    fi
    if ! page_results="$(gh api --hostname github.com "repos/$repository/rules/branches/$encoded_branch" --paginate --jq 'any(.[]; .type == "pull_request")')"; then
        fail "cannot read active rules for the default branch of $repository"
    fi
    protected=false
    while IFS= read -r page_result; do
        case "$page_result" in
            true)
                protected=true
                ;;
            false) ;;
            *)
                fail "GitHub returned an invalid protection result for $repository"
                ;;
        esac
    done <<<"$page_results"
    if [[ -n "$ttl_ms" ]]; then
        agent-gate kv set github-protection "$key" "$protected" PX "$ttl_ms" >/dev/null
    fi
    printf '{"pr_protected":%s}\n' "$protected"
}

main "$@"
