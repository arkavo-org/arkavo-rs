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
load it, and renames the result to `staging/arks`. With HTTP/3 (the default) it
stages `arks-probe` the same way. `--env FILE` copies a settings file in as
`staging/arks.env` after checking its form (below). It prints the SHA-256 of
every staged file.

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

## Supervised start

arks can also run under a supervisor (launchd) that owns its sockets and
restarts it with no gap in listening. What arks provides for that:

- **Inherited sockets.** With `LISTEN_FDS=2`, arks serves on a listening TCP
  socket at fd 3 and a UDP socket at fd 4 (HTTP/3) instead of binding `PORT`
  itself. It needs TLS and the `http3` feature, checks the socket types, that
  the TCP socket is not connected and that both are bound to `PORT`, and
  refuses to start otherwise. `LISTEN_PID` is not used. The variables are
  removed from the environment once read.
- **`arks --preflight`.** Runs the startup checks and loads (keys, certificates,
  FairPlay credentials, KMS, the first takedown scan) and exits 0 without
  binding anything, or non-zero with the reason. Every arks file setting
  (`*_PATH`, and each entry of a `*_PATHS` list) must be absolute; the files
  that otherwise default to the working directory must be set. Other
  variables in the environment are not checked.
- **Arguments.** arks takes no arguments other than `--preflight` (and the
  `c2pa-csr` tool); anything else stops startup, so a mistyped `--preflight`
  never starts a serving process.
- **SIGTERM.** arks stops accepting, lets open HTTP connections finish (HTTP/1.1
  closes after the response in flight, HTTP/2 gets GOAWAY, idle connections
  close at once) for up to 10 seconds, then closes what is left and exits 0.
  The same bound applies with and without TLS.
- **`arks-probe <bind-ip> <https-url>`.** One HTTP/3 GET of the URL, sent to
  `<bind-ip>` with SNI and certificate verification for the URL's host against
  the public web roots compiled into the binary (there is no option to skip
  verification). Exits 0 only on 200 within 8 seconds.
- **`RTMP_BIND_HOST`** binds RTMP to one address (default all interfaces); a
  value that is not an IP address, or a failed bind, stops startup.
- **`APPLE_APP_SITE_ASSOCIATION_PATH`** names the file served at
  `/.well-known/apple-app-site-association` (default: the working directory's
  `apple-app-site-association.json`).

`arks.env` is read as data, not sourced: one `KEY=value` per line, the value
literal to the end of the line, `#` comments and blank lines allowed. The stage
script refuses quotes, `$`, backticks, `export` and a key set twice.
