# Test vectors — draft-tonyai-a2a-trust-04

Vectors 01–10 are the test vectors of §16.3, described in Appendix A of the
draft: "concrete examples of valid and invalid chains and requests". Produced by
the playground's own code paths
(`scripts/build-vectors.mjs`, written by `scripts/gen-vectors.mjs`), each
checked as it is built: a vector whose outcome differs from the one it states
stops the run.

## Forms

- **Chain documents** (`01`–`07`). Each `document` is one complete chain
  document exactly as the page validates it; `expected` is the verdict, and for a
  refusal its code and the clause that governs it. A `relying_party` member, where
  present, gives a setting the case needs: `signature_rows` are the rows of
  Table 2 (§3.1) the relying party supports. `01` and `02` also carry the exact
  JCS preimage of every signed or hashed object (`jcs_preimages`), and the
  expected result of every stage.
- **The time of attestation** (`08`). A signer's revocation entry against a
  time of attestation, and whether the attestation stands (§9.4).
- **Registry requests** (`09`). What the Registry must refuse (§12.1, §12.4).
- **Delegated requests** (`10`). Each case presents a certificate, a Delegation
  Token and a DPoP proof to the relying party the file configures; requests in one
  case reach the same relying party in order (§10.6).

- **Grant revocation and delegation** (`11`). Contributed after draft -04; not
  listed in its Appendix A. Process before.requests in order
  using before.document.crl, then explicitly replace the relying party's CRL
  with after.document.crl (retaining its proof replay state), then process
  after.requests. Each request has its expected result; the transition lists
  affected certificate serials and the Registry's expected new-spawn refusal.
  This does not test revocation propagation latency.

## Use

1. **Canonicalization:** your JCS of each `body` and extension must equal the
   `jcs_preimages` string byte for byte.
2. **Signatures:** verify each `owner_sig` and `pa_sig` under the named
   authority certificate over that preimage, in the form Table 2 assigns to its key
   type, or the WebAuthn form of §9.3 where the Owner certificate carries the key
   purpose 1.3.6.1.4.1.67648.3. They will not byte-match anything you produce.
3. **The verdict:** your validator must reach `expected`.

**The clock:** every certificate, policy, grant and token here is time-bound.
Validate as of `generated_at`. Long after it, `ERR_CERT_EXPIRED` is the correct
verdict, not a defect in the vector; a validator tested against `expected` should
take an injectable clock. A time-window vector names its window relative to the
day `generated_at` falls on.

**Paste into the playground:** copy just a `document` object into the editor
and press Validate. The other members are vector metadata, not part of the
document schema (§3), and are refused as unknown fields if pasted with it.
The page's editor validates with every row of Table 2 supported, so a vector
whose `relying_party` turns a row off reaches its `expected` verdict only in a
validator configured that way; pasted into the page, it reads as it would under
the earlier rules.

| file | vectors |
|---|---|
| `01-single-organization.json` | One Registry, a root orchestrator, one child spawned from it, and a dual-signed policy narrowing the child within its ceiling. |
| `02-cross-organization-grant.json` | The same chain with the child re-issued under partner-org and a grant from partner-org to playground-org (§13.2), signed by the grantor's Owner and Policy Authority. |
| `03-certificate-profile.json` | a -03 certificate is refused (ERR_UNKNOWN_CRITICAL_EXT); SPIFFE ID missing (ERR_SPIFFE_ID); SPIFFE ID duplicated (ERR_SPIFFE_ID); SPIFFE ID in another trust domain (ERR_SPIFFE_ID); SPIFFE ID naming another agent (ERR_SPIFFE_ID_MISMATCH) |
| `04-time-windows.json` | inside its hours (PASS); a call outside its hours (ERR_OUTSIDE_HOURS); a lowercase weekday (ERR_HOURS_INVALID); HoursZone differs from AllowedHoursZone (ERR_HOURS_ZONE_MISMATCH) |
| `05-signers-and-rules.json` | an RSA signer at a relying party with RSA turned off (ERR_SIGNATURE_ALGORITHM); an attestation the current rules refuse (ERR_NOT_GRANDFATHERED); the same document under the earlier rules (PASS); a DELETED template's certificate (ERR_AGENT_REVOKED) |
| `06-encoding.json` | an integer above 2^53 - 1 (ERR_INTEGER_RANGE); IssuedAt too far in the future (ERR_POLICY_EXPIRED); policy version 0 is accepted (PASS) |
| `07-webauthn-owner.json` | a WebAuthn-form Owner signature (PASS); a duplicate member in clientDataJSON (ERR_DUPLICATE_MEMBER); a Table 2 signature under a WebAuthn Owner certificate (ERR_WEBAUTHN_SIG) |
| `08-time-of-attestation.json` | revoked after the attestation, not for key compromise; revoked before the attestation; key compromise, invalidity date after the attestation; key compromise, invalidity date at the attestation; key compromise with no invalidity date |
| `09-registry.json` | a new template with a DELETED Subject; a certificate for a DELETED template's last key; a renewal from an attestation the current rules refuse |
| `10-delegated-requests.json` | a valid bound token; a token presented by a different agent; a replayed proof; alg none; a token outliving its certificate |
| `11-grant-revocation-delegation.json` | valid parent and child before grant revocation; revoked child refused and parent accepted after CRL refresh; new spawn under revoked grant refused |

No private key is included; none is needed to verify.
Vectors 01–10 generated 2026-11-24T17:48:06.656Z;
vector 11 generated 2026-11-30T21:02:22.963Z.
Every run mints fresh keys, so the files change on every run and are checked in as
a snapshot, not as a fixed point.
