# Offline training capture guard

The guard reads chat-completion captures from `raw/YYYY-MM-DD/<record_id>.json`
on Linux with Python 3.12 or newer. A record ID is a lowercase 64-character hex
digest. Create the `raw`, `cleaned`, and `quarantine` directories on the same
filesystem before running a batch. The CLI checks that the storage root is a
LUKS2 mount. The `--test-no-luks` flag is for isolated tests.

Select a trusted, local backend with `--backend module:factory`. The factory
takes no arguments and returns a `ZeloBackend`. Its provenance supplies
`model_revision` and `model_precision`. A backend that runs out of generation
space raises `TruncatedGeneration` so the guard can retry with overlapping
windows. The CLI loads the backend after preflight.

From this directory, run the fixture backend against a test store with:

```sh
python3 -m training_capture_guard --storage-dir ./test-store --stub-ok --test-no-luks --dry-run
```

The stub returns `OK` by default. Use synthetic captures to exercise it.
`--dry-run` reports the same disposition counts without writing artifacts.
`--max-records` and `--max-wall-seconds` bound each batch at record boundaries.
An optional `--health-stamp` file contains `{"healthy":true,"checked_at":0}`
with a current Unix timestamp in place of `0`. The default maximum stamp age
is 60 seconds.

Consumers call `verify_cleaned_record(path, cleaned_root, accepted_policy_digests)`
before using a cleaned record. The CLI exposes the same check through
`--verify PATH --accept-policy-digest DIGEST`. Keep the accepted digests in
consumer configuration and admit only the intended model and guard policy.

The systemd templates expect the module on the isolated interpreter's system
module search path. Set the backend in a service override before enabling the
timer.
