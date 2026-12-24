# TLS versions

Which TLS versions arks accepts on inbound connections and requires on outbound ones,
and which certificate it serves.
All TLS in arks is rustls; there is no OpenSSL on these paths.

## Inbound

| Listener | Versions | Where |
|---|---|---|
| TCP (HTTPS, WebSocket), `$PORT` | TLS 1.3 only; with `TLS_ALLOW_TLS12=true`, also 1.2 (1.3 preferred) | `load_rustls_config` in `src/bin/main.rs`, `src/modules/tls_profile.rs` |
| HTTP/3 (QUIC), UDP `$PORT` | TLS 1.3 only (QUIC requires it) | `src/modules/h3.rs` |

One listener serves every client (`/ws`, `/media`, KAS, `/c2pa`, `.well-known`), so a
client without TLS 1.3 fails the handshake on all of them. ArkavoKit also requires TLS 1.3
on its side for C2PA and identity calls (ArkavoKit#38).

`TLS_ALLOW_TLS12` (default `false`; `true`/`false`, `1`/`0`, `yes`/`no`, anything else
stops startup) re-admits TLS 1.2 as an ops rollback if a client turns out to need it.
arks logs a warning at startup while it is on. A 1.3-capable client still gets 1.3: TLS
1.3's downgrade protection (RFC 8446 §4.1.3) stops an attacker forcing it down to 1.2.

### Request header size

The TCP listener caps an HTTP/2 request's header list (every header together,
so the `Authorization` CWT plus any `X-Entity-Token` device CWTs) at 128 KiB
(`MAX_HEADER_LIST_BYTES` in `src/bin/main.rs`; hyper's default is 16 KiB). An
Arkavo CWT names every active Patreon membership with its campaign and tiers,
about 581 base64 characters each. Identity mints person tokens of at most
65,536 characters and DeviceCheck CWTs of at most 8,192 (ML-DSA-87 signatures
included), so 128 KiB takes both with room for a DPoP proof (#161).
A request over the cap is refused by hyper before any handler runs. HTTP/1.1
already allows hyper's ~400 KiB read buffer; the HTTP/3 listener sets no cap.

## Merkle Tree Certificate

arks can serve a Merkle Tree Certificate (MTC,
[draft-ietf-plants-merkle-tree-certs](https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/))
beside its usual certificate, on both listeners. It is off unless both variables are set:

```bash
export TLS_MTC_CERT_PATH=/path/to/mtc.pem      # the MTC, PEM
export TLS_MTC_KEY_PATH=/path/to/mtc_key.pem   # its PKCS#8 ML-DSA private key, PEM
export TLS_MTC_KEY_TYPES=ml-dsa-87             # optional; the default shown
```

With both paths unset the listeners are built exactly as before. One without the other, either
without `TLS_CERT_PATH`, a relative path (`--preflight`), an unreadable file, a key of a type
that `TLS_MTC_KEY_TYPES` does not name or a key that is not the certificate's stops startup
and `arks --preflight`.

A standalone MTC is an X.509-encoded certificate with an ML-DSA subject key, so serving it
needs nothing MTC-specific: arks sends the certificate and signs the handshake with the
ML-DSA key. Checking the proof inside the certificate is the client's work (#215). The
certificate file may start with a `CERTIFICATE PROPERTIES` block (the ACME
`application/pem-certificate-chain-with-properties` format); arks skips it.

### Key types

`TLS_MTC_KEY_TYPES` is a comma list of `ml-dsa-44`, `ml-dsa-65` and `ml-dsa-87`: the ML-DSA
parameter sets the MTC's key may have, checked at startup and at every reload. An unknown or
repeated name stops startup.

The default is `ml-dsa-87` alone, the set CNSA 2.0 names. The setting exists because the
issuers differ:

| Issuer | Subscriber keys it takes |
|---|---|
| Arkavo MTC (`arkavo-ca`) | ML-DSA-44, 65, 87 (certark's default is 65; use `--key-type ml-dsa-87` for arks) |
| Let's Encrypt, profile `mtcshortlived`, staging only (2026-12-22) | ML-DSA-44 only |

So a Let's Encrypt MTC needs `TLS_MTC_KEY_TYPES=ml-dsa-44` (or a list with it). The key signs
only the TLS handshake, for as long as the certificate lives; it protects no stored data. The
issuer's own signature inside an MTC is ML-DSA-44 whichever key the subscriber has: it is the
only CA and mirror key type `arkavo-ca` uses and Chrome's root program takes today. A larger
subscriber key therefore does not make an MTC chain ML-DSA-87 end to end.

The provider (`crypto-profile-awslc4`) signs with ML-DSA-87 keys only. ML-DSA-44 and
ML-DSA-65 keys are signed in `src/modules/tls_ml_dsa.rs`, with the same AWS-LC FIPS module
through `aws-lc-rs`. The setting affects this certificate alone: `TLS_CERT_PATH` and what arks
accepts from its peers do not change.

### Which client gets it

**No public client trusts an MTC issuer yet** (no browser, no Apple platform), so the usual
chain in `TLS_CERT_PATH` stays the default. A handshake gets the MTC only when all of these
hold; every other handshake gets the usual chain:

1. the ClientHello's `signature_algorithms` offers the scheme the key signs with
   (`ML_DSA_87` for an ML-DSA-87 key);
2. the ClientHello's `certificate_authorities` extension (RFC 8446 §4.2.4) contains the
   MTC's issuer Name, compared byte for byte as DER;
3. the MTC's `notAfter` has not passed.

Offering ML-DSA alone is not a trust signal: a client can check an ML-DSA signature
without trusting any MTC issuer. A relying party built on rustls sends the hint by
returning the issuer from `ServerCertVerifier::root_hint_subjects`; Arkavo's `mtc-rustls`
does with `MtcServerVerifier::with_issuer_hint`. The trust anchor identifiers extension
(draft-ietf-tls-trust-anchor-ids) is the signal the MTC draft recommends, and it advises
relying parties against `certificate_authorities`, because a landmark-relative certificate has
the same issuer. arks does not use it: rustls 0.23 does not expose it to the server. Until it
does, configure only a standalone MTC here, never a landmark-relative one. There is no
per-hostname (SNI) override.

ML-DSA signs TLS 1.3 handshakes only, so a client that asks for the MTC must negotiate
TLS 1.3 (it always does on HTTP/3). A client that offers only ML-DSA and does not name
the issuer is given the usual chain and its handshake fails, as it would without an MTC.

### Renewal without a restart

An MTC lives seven days or less. arks reads both files again every 30 seconds
(`RELOAD_INTERVAL` in `src/modules/tls_mtc.rs`), compares their content with the pair it is
serving, checks a changed pair in full as at startup, and switches both listeners to it at
once; connections already open are not affected. If the files cannot be read or do not
pass (the usual case is a new certificate written before its key), arks keeps serving the
last good pair and logs `Merkle Tree Certificate reload refused` at ERROR once per distinct
fault. Write each file by rename so arks never reads half of one.

If the pair is not renewed in time, arks stops sending the expired MTC, logs
`the Merkle Tree Certificate has expired` at ERROR, and every client gets the usual chain
until a new pair is in place. `TLS_CERT_PATH` and `TLS_KEY_PATH` are still read once, at
startup.

At startup arks logs the MTC's issuer, `notAfter` and scheme, or that none is configured.

### Limits

- ML-DSA keys only, of the types in `TLS_MTC_KEY_TYPES`.
- The key file is an unencrypted PKCS#8 `PRIVATE KEY` that carries the seed: RFC 9881's
  `seed` or `both` form. The `expandedKey`-only form is refused.
- One MTC at a time, from one issuer.
- arks does not check the MTC's proof, its names or its `notBefore`; it checks only that
  the key matches and the certificate has not expired. A pair that is already expired at
  startup is loaded and logged as expired, and is not sent.

## Outbound

| Link | Client | Minimum |
|---|---|---|
| Identity: COSE keys (`{OIDC_ISSUER}/.well-known/cose-keys`), service tokens (`{OIDC_ISSUER}/oauth/token`) | `reqwest` | TLS 1.3 |
| opentdf-platform (`OPENTDF_PLATFORM_URL`): `GetDecision`, proxy, AuthZEN facade | `reqwest` | TLS 1.3 when https; plain HTTP on loopback in production |
| AWS KMS (C2PA signing), DynamoDB (moderation) | AWS SDK default HTTPS client | TLS 1.2 |
| C2PA timestamp authority (`C2PA_TSA_URL`) | `ureq`, built by the c2pa crate | TLS 1.2 |
| NATS, Redis | | plain, loopback only |

Every `reqwest` client is built from `modules::http_client::builder()`, which sets the
TLS 1.3 minimum; new outbound clients should start from it too. A server that offers only
TLS 1.2 is refused at the handshake, and the request fails as unreachable (503 on the
licence and token paths, with the cause in the error log).

The AWS SDK and timestamp clients are not pinned. AWS KMS, DynamoDB and the SSL.com C2PA
timestamp authority all offer TLS 1.3, so those links negotiate 1.3, and rustls's
downgrade check applies. Only if one of those services stopped offering 1.3 would the
link fall back to 1.2. Pinning them would need:

- **Timestamp authority:** override `send_timestamp_request` on `RemoteKeySigner`
  (`src/modules/c2pa_kms.rs`) and send the RFC 3161 request with a 1.3-only client.
  The c2pa crate builds its own `ureq` agent.
- **AWS SDK:** a custom HTTP client restricted to TLS 1.3, passed to the SDK config.

## Checking a link

```bash
openssl s_client -connect <host>:443 -servername <host> -tls1_3 </dev/null
openssl s_client -connect <host>:443 -servername <host> -tls1_2 </dev/null
```
