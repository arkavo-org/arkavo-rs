# Assessment record test files

Key-envelope packages (`urn:arkavo:fairplay:key-envelope:1`) with an assessment record in the manifest and a device
signature in the encrypted envelope, for tests of the license service's checks.

**Every key here is a throwaway test key, derived from a public label, and protects nothing.** The app id, the device
and the media are invented: the media inventory's digests are of no file.

`tools/fixtures/assessment_record.py` writes this directory, this file included, and always writes the same bytes. Change
it there. `AssessmentRecordFixtureTests` checks the files against the package's own code.

## Layout

- `expected.json`: `device` (`appId`, `keyId`, `publicKey`), and `cases`. Each case has a `name`, its files, a `result`
  (`accept` or `refuse`), the `check` that refuses it, and the `reason`. Paths are relative to this directory.
- `dek.hex`: the 32-byte DEK of every case, in hex.
- `<case>/manifest.json`: the TDF manifest.
- `<case>/0.payload`: the encrypted envelope (nonce, ciphertext, tag). A case without one uses `valid-none/0.payload`;
  `expected.json` names the file.

A refused case fails only the check it names, whichever order the checks run in. Without an assertion or a device
signature, the checks that read it have nothing to look at.

## Cases

| Case | Result | Check | Reason |
|---|---|---|---|
| `valid-none` | accept |  | No category: the record's list is empty and the policy's one value is `none`. |
| `valid-nudity-violence` | accept |  | Both categories, in the record and in the policy. |
| `changed-statement` | refuse | `assertion-binding` | The record was replaced after the assertion was bound. The device signature is over the new record. |
| `changed-id` | refuse | `assertion-binding` | The assertion's id was changed to `assessment-2` after it was bound. |
| `other-key` | refuse | `assertion-binding` | The binding is keyed with another key than the DEK. |
| `alg-none` | refuse | `assertion-binding` | The binding is an unsigned JWS, `alg: none`. |
| `alg-hs512` | refuse | `assertion-binding` | The binding is a correct HS512 JWS under the DEK. Only HS256 is allowed. |
| `no-assertion` | refuse | `assessment-count` | The manifest has no `assertions`. |
| `two-assessments` | refuse | `assessment-count` | Two bound assessments, with the ids `assessment` and `assessment-2`. |
| `duplicate-id` | refuse | `assessment-count` | The same bound assessment twice, so two assertions with one id. |
| `wrong-case-schema` | refuse | `assessment-schema` | The statement's `schema` is `urn:arkavo:creator:Assessment-Record:2`. The record's own `schema` is right. |
| `categories-differ` | refuse | `record-policy` | The record says `nudity` and the policy says `none`. The device signed both. |
| `other-recording` | refuse | `signature` | The device signed the same record with the policy of another recording. |
| `category-3` | refuse | `build-category` | The app was signed for development: the build category is 3. |
| `category-missing` | refuse | `build-category` | The authenticator data's extension map is empty. |
| `category-number` | refuse | `build-category` | The build category is the CBOR number 2, not a 4-byte string. |
| `other-app` | refuse | `app-id` | The authenticator data starts with the hash of another app id. |
| `changed-key-id` | refuse | `key-id` | `keyId` is another key's id. The signature is by the listed device key. |
| `no-device-signature` | refuse | `device-signature` | The envelope has no `deviceSignature`. |
| `extra-member` | refuse | `device-signature` | `deviceSignature` has a third member, `counter`. |
| `changed-media-key` | refuse | `media-key` | The envelope's video key is not the one the policy's `keyBinding` is of. |

## Keys

| Key | Value |
|---|---|
| Device public key (P-256, X9.62 uncompressed, base64) | `BFvEpCEuAaJ12XkDKhnMDyJ/6054BjuBHWgv9oSQSbMuxTfb+1khE3FC72VZqgAQwoDZaQuTYyothGbZT0JizAc=` |
| Its `keyId`, base64(SHA-256(those 65 bytes)) | `UFxpeCeLTUeN3XS1arGzNJDWOMzXv6Y/IUs6gqy/wus=` |
| App id | `TEAMID1234.com.example.recorder` |
| ML-KEM-1024 envelope key id (`kid`) | `371215cd958ed52ffdce623a3b4d0a65` |
| ML-KEM-1024 envelope private key (64-byte seed `d ‖ z`, hex) | `e4f34cf3a8a2e75f1372b1b19689950b2d5b9e752193f25f03de984dc6212e907b98b9647a3365a37aa918ff98d807513caef9953c64175276dd864c42c47dfd` |

## The assertion

`assertions[0]` has id `assessment`, type `other`, scope `tdo`, appliesToState `unencrypted` and a statement of format
`string` and schema `urn:arkavo:creator:assessment-record:2`. Its value is the record: sorted names, no whitespace.
`configDigest` is a SHA-256 as 43 characters of unpadded base64url.

The binding is OpenTDF's: a compact HS256 JWS keyed with the DEK, with the claims `assertionHash`, the hex SHA-256 of the
assertion's RFC 8785 JSON without `binding`, and `assertionSig`, base64(payload tag ‖ the 32 bytes of that SHA-256).

## The device signature

`deviceSignature` has exactly `keyId` and `assertion`, both padded standard base64. `assertion` imitates App Attest: the
CBOR map `{signature, authenticatorData}`, where

```
authenticatorData = SHA-256(app id) ‖ 0xC0 ‖ 4-byte counter ‖ CBOR {"apple_validation_category_01": h'02000000'}
clientDataHash    = SHA-256("arkavo-assessment-record-v2\n" ‖ SHA-256(record bytes) ‖ SHA-256(decoded policy bytes))
nonce             = SHA-256(authenticatorData ‖ clientDataHash)
signature         = DER ECDSA P-256 with SHA-256, over the message nonce
```

**The nonce is the message, not the digest.** ECDSA with SHA-256 hashes it again, so the integer signed is
SHA-256(nonce). Apple's *Validating apps that connect to your server* says only that the signature "is valid for `nonce`".
A real macOS assertion verifies this way and not with the nonce as the digest. The same assertion has the flags `0xC0`
though no attested credential data follows, and the build category as a 4-byte string, lowest byte first.
