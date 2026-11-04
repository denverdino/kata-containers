#!/usr/bin/env bash
# Copyright 2026 The Kata Containers Authors
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
[[ $# == 1 ]] || { echo 'expected one phase' >&2; exit 2; }
case "$1" in
  fetch)
    rustc --version
    cargo --version
    cargo fetch --locked
    ;;
  build)
    cargo test --locked --offline --no-run
    cargo build --locked --offline --bin virtiofsd
    sha256sum "$CARGO_TARGET_DIR/debug/virtiofsd"
    "$CARGO_TARGET_DIR/debug/virtiofsd" --print-capabilities
    cargo metadata --locked --offline --format-version 1 > scoped-cargo-metadata.json
    ;;
  test)
    listing=$(cargo test --locked --offline --no-default-features --lib scoped_snapshot -- --list)
    printf '%s\n' "$listing"
    [[ "$listing" == *'scoped_snapshot_replaced_live_file_keeps_old_handle_invalid: test'* ]] || { echo 'required scoped snapshot test was not discovered' >&2; exit 1; }
    for repetition in 1 2 3; do
      echo "scoped snapshot repetition $repetition"
      cargo test --locked --offline --no-default-features --lib scoped_snapshot -- --nocapture
    done
    ;;
  *) echo 'unknown phase' >&2; exit 2 ;;
esac
