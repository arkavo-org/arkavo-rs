# Deploying arks

The steps for replacing a running arks (and the files it starts with) on a
host that runs `production/start.sh`. Every step is about one rule: **what you
validate, hash and get approved is the exact file that goes live.**

## 1. Stage

Build and stage into a directory beside production, not into it:

```sh
scripts/stage-arks.sh --output /path/to/staging
```

The script builds the release, copies it to a temporary name, adds the rpaths,
puts the AWS-LC FIPS library beside it, checks statically that the binary will
load it, and renames the result to `staging/arks`. It prints the SHA-256 of the
binary and of the library.

`target/release/arks` is not a deployable file: on macOS it does not find the
FIPS library and aborts at start (`dyld: Library not loaded:
@rpath/libaws_lc_fips_…_crypto.dylib`). Never copy it into `production/`.

## 2. Validate the staged file

Start `staging/arks` beside production on loopback test ports with
production's environment, isolated from production's data (an empty Redis
database index, NATS subjects nothing consumes, read-only requests only), then
stop it.

- **Do not set `DYLD_LIBRARY_PATH`** (or `LD_LIBRARY_PATH`). It hides a binary
  that cannot find its libraries on its own.
- Run the file from `staging/`, where the library sits beside it, as it will in
  `production/`.
- Check the log for errors and the startup lines you expect, and that the test
  process is gone afterwards.

## 3. Approve by hash

Present the SHA-256 values printed in step 1 for approval. If anything changes
the staged file afterwards, its hash changes: re-validate and re-approve.

## 4. Back up

Copy each file about to be replaced to `<name>.pre-<version>` in `production/`
with `cp -p`, including `libaws_lc_fips_*_crypto.dylib`, and check each copy's
hash against the live file.

## 5. Swap

With production stopped, write each new file beside its target under a
temporary name, check its hash, then `mv` it into place, so a failed copy never
leaves a half-written file. Check the live hashes against the approved list.

## 6. Start and check

Start `production/start.sh`. Check the startup lines, the public
`/kas/v2/kas_public_key` (200), and the platform log for errors.

## Rollback

With production stopped (the copies are in place, so never with it running):

```sh
cd production && for f in arks libaws_lc_fips_*_crypto.dylib <other files>; do
    cp -p "$f.pre-<version>" "$f"
done
```

Then start `production/start.sh` again.
