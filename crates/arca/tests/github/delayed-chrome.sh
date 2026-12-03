#!/bin/sh
# Point ARCA_TEST_CHROME at this fixture to reproduce cold startup beyond the 30-second CDP command deadline.
# Set ARCA_TEST_REAL_CHROME to use a different Chrome binary.
status=0
timeout 32s sleep infinity || status=$?
[ "$status" -eq 124 ] || exit 1
exec "${ARCA_TEST_REAL_CHROME:-/usr/bin/google-chrome}" "$@"
