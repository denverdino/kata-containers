#!/bin/sh
# Copyright 2026 The Kata Containers Authors
# SPDX-License-Identifier: Apache-2.0
set -eu
fixture_dir=$(dirname -- "$(readlink -f -- "$0")")
printf '%s\n' "$$" > "$fixture_dir/ready"
exec cat "$fixture_dir/gate"
