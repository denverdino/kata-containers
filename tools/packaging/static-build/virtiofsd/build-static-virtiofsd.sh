#!/usr/bin/env bash
#
# Copyright (c) 2022 Intel Corporation
#
# SPDX-License-Identifier: Apache-2.0

set -o errexit
set -o nounset
set -o pipefail

ARCH=${ARCH:-$(uname -m)}
ARCH_LIBC=""
LIBC=""

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# shellcheck source=/dev/null
source "${script_dir}/../../scripts/lib.sh"

virtiofsd_repo="${virtiofsd_repo:-}"
virtiofsd_version="${virtiofsd_version:-}"
readonly scoped_patch="${script_dir}/patches/0001-scoped-snapshot-identity.patch"
readonly scoped_base=c2540f8db14caba81c1e37fba23fc7bf2cd7f0dd

[[ -n "${virtiofsd_repo}" ]] || die "failed to get virtiofsd repo"
[[ -n "${virtiofsd_version}" ]] || die "failed to get virtiofsd version"
[[ -f "${scoped_patch}" ]] || die "missing scoped snapshot source patch"

[[ -d "virtiofsd" ]] && rm -r virtiofsd

build_virtiofsd_from_source() {
	echo "build virtiofsd from source"
	# shellcheck source=/dev/null
	. /etc/profile.d/rust.sh

	git clone --branch main "${virtiofsd_repo}" virtiofsd
	pushd virtiofsd

	git reset --hard "${virtiofsd_version}"
	[[ $(git rev-parse HEAD) == "${scoped_base}" ]] || die "scoped snapshot patch requires pinned virtiofsd 1.14.0"
	git apply --check "${scoped_patch}"
	git apply "${scoped_patch}"

	# shellcheck disable=SC2154
	export RUSTFLAGS='-C target-feature=+crt-static'"${EXTRA_RUST_FLAGS}"
	export LIBSECCOMP_LINK_TYPE=static
	export LIBSECCOMP_LIB_PATH=/usr/lib/${ARCH_LIBC}
	export LIBCAPNG_LINK_TYPE=static
	export LIBCAPNG_LIB_PATH=/usr/lib/${ARCH_LIBC}

	# shellcheck disable=SC2154
	cargo build --locked --release --target "${RUST_ARCH}-unknown-linux-${LIBC}"
	cargo metadata --locked --offline --format-version 1 \
		--filter-platform "${RUST_ARCH}-unknown-linux-${LIBC}" > scoped-cargo-metadata.json

	binary=$(find ./ -name virtiofsd)
	mv -f "${binary}" .
	chmod +x virtiofsd
	{
		printf 'base=%s\n' "${scoped_base}"
		sha256sum "${scoped_patch}" Cargo.lock virtiofsd scoped-cargo-metadata.json LICENSE-APACHE LICENSE-BSD-3-Clause
		rustc --version
		cargo --version
	} > scoped-build.txt

	popd
}

build_virtiofsd_from_source
