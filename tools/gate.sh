#!/usr/bin/env bash
# The gate: every command a pull request must pass, each written here and nowhere else.
#   tools/gate.sh                  every step, in the order of --list; stops at the first that fails
#   tools/gate.sh <step> [step]    those steps alone; each hosted job runs the step of its own name
#   tools/gate.sh --list           the steps
#   tools/gate.sh --plan <step>    the versions a hosted job sets up, as name=value lines
#   tools/gate.sh --docs-only      true where a hosted job has nothing to build, else false; a job
#                                  asks the copy its pull request is to merge into, not its own
#   tools/gate.sh --gate-changed   true where a pull request changes the gate itself, then the files
#                                  it changes there, one a line; else false; asked of the same copy
# It needs git, python3, rustup, and for `reference-client` Node and npm. cargo-nextest is installed at
# the version below into GATE_TOOLS (an absolute path; default: gate-tools in the target directory),
# never into ~/.cargo. Cargo.lock is not tracked (a library), so no command on the crate is `--locked`.
set -euo pipefail

# The pinned versions: a change here moves the desk, the hosted jobs and their caches together.
RUST=1.100.1
NODE=22 # the hosted jobs' Node; at a desk, this or a later one
NEXTEST=0.9.150

STEPS=(secrets locks fmt clippy test vectors wasm32 reference-client)

# The documents: a pull request to the default branch that changes nothing else builds nothing. An
# allow list, so a file it does not name builds. No test and no build reads one of these. A change
# of this list, or of docs_only below, counts once it is on the default branch.
DOCS='^(README|CHANGELOG|RELEASING)\.md$|^docs/[^/]+\.md$|^LICENSE-(APACHE|MIT)$'

# The gate's own files: a pull request that changes one names it in every job, for a person to read.
# The rule that makes the list: every file whose change can alter what the steps run or how they
# judge, and that is not itself built and tested by them. So the manifest, src/, tests/ and examples/
# are not on it: they are always built whole. A folder is named whole, also where a link or a
# submodule stands in its place; a file that its tool looks for in every folder is named in every
# folder. (A quote opens and closes a name that git had to escape.)
# A change of this list counts once it is merged.
GATE='^"?((tools|\.github|\.config|\.cargo)(/|"?$)|\.gitmodules"?$|(.*/)?(\.gitattributes|\.?(rustfmt|clippy)\.toml)"?$)'

# The steps. In one of several commands each command but the last ends in `|| return`, so that the
# first failure is the step's own, whatever the shell's options and however the step is called.

# The tree, and the lines added since the base: a pull request's or a push's base (BASE_SHA), the
# previous release on a tag, origin/main at a desk; the whole history where that base is not here.
step_secrets() {
  local base=${BASE_SHA-origin/main}
  if [ "${REF_TYPE:-}" = tag ]; then
    base=--tag
  elif [ -z "$base" ] || ! git cat-file -e "$base^{commit}" 2>/dev/null; then
    base=--all
  fi
  tools/ci/secrets_scan.sh "$base"
}

# One bsv-rs per lock: a committed Cargo.lock that holds two bsv-rs entries fails.
step_locks() {
  local lock n found=0 status=0
  while IFS= read -r -d '' lock; do
    found=$((found + 1))
    n=$(grep -c '^name = "bsv-rs"$' "$lock" || true)
    echo "$lock: $n bsv-rs"
    if [ "$n" -gt 1 ]; then
      echo "::error file=$lock::$n bsv-rs entries; one bsv-rs per lock"
      status=1
    fi
  done < <(git ls-files -z -- 'Cargo.lock' '*/Cargo.lock')
  [ "$found" -gt 0 ] || echo 'no committed Cargo.lock'
  return "$status"
}

step_fmt() {
  cargo fmt --all -- --check
}

# Every target with every feature, then the library as its consumers build it: the default features,
# the axum feature alone, and wasm32.
step_clippy() {
  cargo clippy --all-targets --all-features -- -D warnings || return
  cargo clippy --lib -- -D warnings || return
  cargo clippy --lib --features axum -- -D warnings || return
  cargo clippy --lib --target wasm32-unknown-unknown -- -D warnings
}

# The tests build with the dev-dependencies, whose axum has its default features; a caller's build of
# the feature does not, so the library is built with that feature alone too.
step_test() {
  install_nextest || return
  run_nextest --all-features || return
  cargo test --doc --all-features || return
  build --lib --features axum
}

# With the default features: the BRC-29 conformance vectors (22 cases, a byte-pinned copy under
# tests/vectors/), the witnesses of a payment's size and counts, and the payment tests.
step_vectors() {
  cargo test --test conformance_brc29 || return
  cargo test --test payment_limits || return
  cargo test --lib 'payment::' || return
  cargo test --lib 'payment_core::'
}

# Cloudflare Workers call the payment check, so the crate must build there.
step_wasm32() {
  build --target wasm32-unknown-unknown
}

# The reference's own client (@bsv/sdk AuthFetch, tools/reference-client) drives the example server.
# The committed lock names every package of the client's tree.
step_reference-client() {
  build --example axum_server --features axum || return
  (cd tools/reference-client && npm ci --no-audit --no-fund) || return
  (cd tools/reference-client && node check.mjs "$CARGO_TARGET_DIR/debug/examples/axum_server")
}

# What the steps share.

# Every nextest run. A default filter leaves no test out and a failing test is not retried. nextest
# is given an empty configuration file in place of the repository's .config/nextest.toml; a change
# of that one is still a change of the gate's own files (GATE) and carries the warning.
run_nextest() {
  local config=$CARGO_TARGET_DIR/nextest-empty.toml
  : >"$config" || return
  "$TOOLS/bin/cargo-nextest" nextest run --no-fail-fast --config-file "$config" \
    --ignore-default-filter --retries 0 "$@"
}

# A build, which must leave tracked files alone. In a hosted job (GitHub sets GITHUB_ACTIONS=true in
# every one) no tracked file may differ from the commit afterwards; at a desk each must be as the
# build found it, so a person may have edits in hand.
build() {
  local before after
  before=$(git diff --ignore-submodules=none HEAD | git hash-object --stdin) || return
  cargo build "$@" || return
  if [ "${GITHUB_ACTIONS:-}" = true ]; then
    git diff --exit-code --ignore-submodules=none HEAD
    return
  fi
  after=$(git diff --ignore-submodules=none HEAD | git hash-object --stdin) || return
  if [ "$before" != "$after" ]; then
    git diff --ignore-submodules=none HEAD
    echo 'gate: the build changed a tracked file' >&2
    return 1
  fi
}

# The tool is installed where its version is missing, then asked its version before it is used.
# cargo install does nothing where its record already names the version asked for.
install_nextest() {
  cargo install --locked --root "$TOOLS" "cargo-nextest@$NEXTEST" || return
  check_version cargo-nextest "$NEXTEST" "$TOOLS/bin/cargo-nextest" nextest --version
}

# check_version <tool> <pinned version> <command that prints the tool's own>: the answer is that
# version alone, or holds it on a line `release: <version>`, as nextest's does.
check_version() {
  local tool=$1 pin=$2 have
  shift 2
  have=$("$@") || have=
  have=${have##*release: }
  have=${have%%$'\n'*}
  if [ "$have" != "$pin" ]; then
    echo "gate: $tool in $TOOLS says it is '$have', not $pin; remove it there, or its cache entry" >&2
    return 1
  fi
  echo "gate: $tool is $have"
}

# For a hosted job: the versions its setup installs and the key of its tools' cache (their names and
# versions).
plan() {
  local tools=
  case $1 in
    test) tools=-nextest-$NEXTEST ;;
  esac
  echo "rust=$RUST"
  echo "node=$NODE"
  echo "tools=gate-tools-$(uname -s)-$(uname -m)$tools"
}

# The files a pull request changes, from its merge commit: a rename as both its names, a submodule
# as its folder. It fails on anything else.
changed_files() {
  [ "${GITHUB_EVENT_NAME:-}" = pull_request ] || return 1
  git rev-parse --quiet --verify 'HEAD^2' >/dev/null || return 1
  git diff --name-only --no-renames --ignore-submodules=none 'HEAD^1' HEAD
}

# True only for the merge commit of a pull request to the default branch (DEFAULT_BRANCH, which the
# workflow takes from the event) whose every changed file is a document. Whatever is missing
# or cannot be read counts as a change that builds.
docs_only() {
  local changed other=0
  [ -n "${DEFAULT_BRANCH:-}" ] || return 1
  [ "${GITHUB_BASE_REF:-}" = "$DEFAULT_BRANCH" ] || return 1
  changed=$(changed_files) || return 1
  [ -n "$changed" ] || return 1
  grep -qvE "$DOCS" <<<"$changed" || other=$?
  [ "$other" -eq 1 ] # 1: no line outside the list; 0: there is one; 2: grep failed
}

# Prints false, or true and the changed files of GATE; fails, printing neither, where it cannot tell.
gate_changed() {
  local changed files found=0
  changed=$(changed_files) || return 1
  files=$(grep -E "$GATE" <<<"$changed") || found=$?
  case $found in
    0) printf 'true\n%s\n' "$files" ;;
    1) echo false ;;
    *) return 1 ;;
  esac
}

known() {
  case " ${STEPS[*]} " in
    *" ${1:-none} "*) ;;
    *) echo "gate: no step '${1:-}'; the steps are: ${STEPS[*]}" >&2; exit 64 ;;
  esac
}

# Before the cd: a hosted job runs these two from a copy that is in no folder.
case ${1:-} in
  --docs-only) if docs_only; then echo true; else echo false; fi; exit ;;
  --gate-changed) gate_changed; exit ;;
esac

cd "$(dirname "$0")/.."
case ${1:-} in
  --list) printf '%s\n' "${STEPS[@]}"; exit ;;
  --plan) known "${2:-}"; plan "$2"; exit ;;
esac
[ $# -gt 0 ] || set -- "${STEPS[@]}"
for step in "$@"; do known "$step"; done

export RUSTUP_TOOLCHAIN=$RUST
mkdir -p "${CARGO_TARGET_DIR:=target}"
CARGO_TARGET_DIR=$(cd "$CARGO_TARGET_DIR" && pwd)
export CARGO_TARGET_DIR
TOOLS=${GATE_TOOLS:-$CARGO_TARGET_DIR/gate-tools}

for step in "$@"; do
  echo "gate: $step"
  SECONDS=0
  # The step answers for itself, and its failure is the script's: this does not lean on `set -e`.
  "step_$step" || exit
  echo "gate: $step passed in ${SECONDS}s"
done
