#!/bin/sh
# Copyright (c) 2026 The Kata Containers Authors
# SPDX-License-Identifier: Apache-2.0

if [ "${1-}" = binary ]; then
    IFS= read -r chunks || exit 30
    printf '\377\n'
    dd if=/dev/zero bs=65536 count="$chunks" 2>/dev/null
    printf '\n'
    printf 'ready\n' >&3
fi
exec 1>&-
exec 2>&-
IFS= read -r status || exit 31
exit "$status"
