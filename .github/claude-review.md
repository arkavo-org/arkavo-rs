<!-- Guidance for .github/workflows/claude-code-review.yml, read from the base branch. -->

# Review guidance: arkavo-rs

Read CLAUDE.md and, for the area changed, docs/. This server releases keys, so a wrong "allow" is
the worst outcome.

- Every key release and rewrap path must authenticate, check the audience and apply policy before
  any key material is unwrapped. Missing configuration, a failed lookup or an unreadable list must
  refuse, as documented, not allow.
- Compare the REST, ConnectRPC proxy, WebSocket and FairPlay paths: a rule added to one of them often
  belongs in the others.
- Keys, tokens, SPC/CKC data and account identifiers must not reach logs or error responses.
- Parsers of NanoTDF, manifests and policies take untrusted input. Check lengths, limits, duplicate
  JSON members and panics.
- Error codes and bodies in CLAUDE.md and docs/ are contracts that clients act on.
- Settings that are validated at startup must stop startup when wrong. Check that new ones do, and
  that `--preflight` covers them.
