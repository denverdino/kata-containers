#!/usr/bin/env bash
# Copyright 2026 The Kata Containers Authors
# SPDX-License-Identifier: Apache-2.0

# Run only when the shared verification host's scheduler has admitted this stage.
set -euo pipefail
[[ $# == 4 ]] || { echo 'usage: run-scoped-tests.sh SUBSTRATE_ROOT OUTPUT PATCH PATCH_SHA256' >&2; exit 2; }
[[ $(uname -s) == Linux ]] || { echo 'Linux is required' >&2; exit 2; }
substrate=$(cd "$1" && pwd -P)
patch=$(realpath "$3")
patch_sha=$4
[[ $(sha256sum "$patch" | cut -d ' ' -f 1) == "$patch_sha" ]] || { echo 'patch SHA-256 differs' >&2; exit 2; }
script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
source "$substrate/hack/verification/lock.sh"
verification_lock
mkdir "$2"
output=$(cd "$2" && pwd -P)
evidence="$output/evidence"
mkdir -p "$evidence" "$output/cache" "$output/target" "$output/tmp"
cp "$patch" "$evidence/candidate.patch"
prepare() {
  (cd "$substrate"; bash hack/verification/prepare-storage.sh "$(dirname "$output")" "$evidence" 8)
}
finish() {
  local result=$?
  trap - EXIT
  printf '%s\n' "$result" > "$evidence/run.exit"
  exit "$result"
}
trap finish EXIT
prepare > "$evidence/source.storage-receipt"
git clone --quiet --depth 1 --branch v1.14.0 https://gitlab.com/virtio-fs/virtiofsd.git "$output/source" > "$evidence/source.log" 2>&1
revision=$(git -C "$output/source" rev-parse HEAD)
[[ "$revision" == c2540f8db14caba81c1e37fba23fc7bf2cd7f0dd ]] || { echo 'virtiofsd source revision differs' >&2; exit 2; }
git -C "$output/source" apply --check "$patch"
git -C "$output/source" apply "$patch"
tar --exclude=.git -czf "$evidence/source.tar.gz" -C "$output/source" .
sha256sum "$evidence/source.tar.gz" > "$evidence/source.tar.gz.sha256"
cpu_set=$(python3 -c 'import os; print(",".join(map(str, sorted(os.sched_getaffinity(0))[:4])))')
toolchain=$(python3 - "$script_dir/../../../../versions.yaml" <<'PY'
import re, sys
text = open(sys.argv[1]).read()
match = re.search(r'^  virtiofsd:\n(?:(?!^  \S).)*?^    toolchain: "([^"]+)"', text, re.M | re.S)
if not match:
    raise SystemExit('missing pinned virtiofsd toolchain')
print(match[1])
PY
)
builder="kata-virtiofsd-scoped:$(sha256sum "$script_dir/gnu/Dockerfile" | cut -c1-16)-$toolchain"
prepare > "$evidence/builder.storage-receipt"
docker build --cpuset-cpus "$cpu_set" --build-arg "RUST_TOOLCHAIN=$toolchain" -t "$builder" "$script_dir/gnu" > "$evidence/builder.log" 2>&1
image=$(docker image inspect --format '{{.Id}}' "$builder")
python3 - "$output" "$revision" "$patch_sha" "$image" "$cpu_set" "$toolchain" "$(id -u)" "$(id -g)" <<'PY'
import hashlib, json, pathlib, sys
out, revision, patch, image, cpu, toolchain, uid, gid = sys.argv[1:]
root = pathlib.Path(out)
manifest = {str(p.relative_to(root / 'source')): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted((root / 'source').rglob('*')) if p.is_file() and '.git' not in p.relative_to(root / 'source').parts}
(root / 'evidence' / 'source-manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
(root / 'evidence' / 'provenance.json').write_text(json.dumps(dict(source_revision=revision,
    patch_sha256=patch, builder_image=image, cpuset=cpu, rust_toolchain=toolchain,
    caller_uid=int(uid), caller_gid=int(gid), source_files=len(manifest)), indent=2) + '\n')
PY
container=(docker run --rm --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges
  --cpus 4 --cpuset-cpus "$cpu_set" --memory 8g
  --mount "type=bind,src=$output,dst=$output"
  --mount "type=bind,src=$script_dir,dst=/scoped-tools,readonly"
  --workdir "$output/source"
  --env "CARGO_HOME=$output/cache" --env "CARGO_TARGET_DIR=$output/target"
  --env "TMPDIR=$output/tmp" --env CARGO_BUILD_JOBS=4
  --env CARGO_INCREMENTAL=0 --env CARGO_PROFILE_TEST_DEBUG=0)
run_phase() {
  local phase=$1 network=$2 result=0
  prepare > "$evidence/$phase.storage-receipt"
  "${container[@]}" --network "$network" "$image" bash /scoped-tools/in-scoped-tests.sh "$phase" > "$evidence/$phase.log" 2>&1 || result=$?
  printf '%s\n' "$result" > "$evidence/$phase.exit"
  echo "$phase: exit $result; $evidence/$phase.log"
  return "$result"
}
run_phase fetch host
run_phase build none
run_phase test none
