/**
 * Write the §16.3 test vectors for the draft this page implements, passing and
 * failing, to docs/draft/vectors/. They are built and checked by
 * scripts/build-vectors.mjs: a vector whose outcome differs from the one it
 * states stops the run before anything is written.
 *
 *     node scripts/gen-vectors.mjs        # writes docs/draft/vectors/
 */
import { writeFileSync, mkdirSync, readdirSync, rmSync } from 'node:fs';
import { buildVectors } from './build-vectors.mjs';

const root = new URL('..', import.meta.url).pathname;
const out = `${root}docs/draft/vectors/`;
mkdirSync(out, { recursive: true });

const { draft, generated_at, files } = await buildVectors();

// The previous revision's vectors are replaced, not kept beside these.
for (const f of readdirSync(out)) if (f.endsWith('.json')) rmSync(`${out}${f}`);

const common = {
  draft,
  generated_at,
  note: 'Signatures are randomized or verified, never compared: verify them. Certificates are PEM strings inside the JSON, and no private key is included. The agent certificates carry the critical Agent Template extension (1.3.6.1.4.1.67648.1) and, on a child, the critical Agent Spawn extension (1.3.6.1.4.1.67648.2), so openssl verify refuses them by design and openssl verify -ignore_critical accepts them. Validate as of generated_at.',
};
for (const [file, body] of Object.entries(files)) {
  const content = Array.isArray(body) ? { ...common, vectors: body } : { ...common, ...body };
  writeFileSync(`${out}${file}`, `${JSON.stringify(content, null, 2)}\n`);
}

const rows = Object.entries(files).map(([file, body]) => {
  const what = Array.isArray(body)
    ? body.map((v) => `${v.name} (${v.expected.verdict === 'PASS' ? 'PASS' : v.expected.error_code})`).join('; ')
    : body.cases ? body.cases.map((c) => c.name).join('; ') : body.description;
  return `| \`${file}\` | ${what} |`;
});

writeFileSync(`${out}README.md`, `# Test vectors — ${draft}

Vectors 01–10 are the test vectors of §16.3, described in Appendix A of the
draft: "concrete examples of valid and invalid chains and requests". Produced by
the playground's own code paths
(\`scripts/build-vectors.mjs\`, written by \`scripts/gen-vectors.mjs\`), each
checked as it is built: a vector whose outcome differs from the one it states
stops the run.

## Forms

- **Chain documents** (\`01\`–\`07\`). Each \`document\` is one complete chain
  document exactly as the page validates it; \`expected\` is the verdict, and for a
  refusal its code and the clause that governs it. A \`relying_party\` member, where
  present, gives a setting the case needs: \`signature_rows\` are the rows of
  Table 2 (§3.1) the relying party supports. \`01\` and \`02\` also carry the exact
  JCS preimage of every signed or hashed object (\`jcs_preimages\`), and the
  expected result of every stage.
- **The time of attestation** (\`08\`). A signer's revocation entry against a
  time of attestation, and whether the attestation stands (§9.4).
- **Registry requests** (\`09\`). What the Registry must refuse (§12.1, §12.4).
- **Delegated requests** (\`10\`). Each case presents a certificate, a Delegation
  Token and a DPoP proof to the relying party the file configures; requests in one
  case reach the same relying party in order (§10.6).

- **Grant revocation and delegation** (\`11\`). Contributed after draft -04; not
  listed in its Appendix A. Process before.requests in order
  using before.document.crl, then explicitly replace the relying party's CRL
  with after.document.crl (retaining its proof replay state), then process
  after.requests. Each request has its expected result; the transition lists
  affected certificate serials and the Registry's expected new-spawn refusal.
  This does not test revocation propagation latency.

## Use

1. **Canonicalization:** your JCS of each \`body\` and extension must equal the
   \`jcs_preimages\` string byte for byte.
2. **Signatures:** verify each \`owner_sig\` and \`pa_sig\` under the named
   authority certificate over that preimage, in the form Table 2 assigns to its key
   type, or the WebAuthn form of §9.3 where the Owner certificate carries the key
   purpose 1.3.6.1.4.1.67648.3. They will not byte-match anything you produce.
3. **The verdict:** your validator must reach \`expected\`.

**The clock:** every certificate, policy, grant and token here is time-bound.
Validate as of \`generated_at\`. Long after it, \`ERR_CERT_EXPIRED\` is the correct
verdict, not a defect in the vector; a validator tested against \`expected\` should
take an injectable clock. A time-window vector names its window relative to the
day \`generated_at\` falls on.

**Paste into the playground:** copy just a \`document\` object into the editor
and press Validate. The other members are vector metadata, not part of the
document schema (§3), and are refused as unknown fields if pasted with it.
The page's editor validates with every row of Table 2 supported, so a vector
whose \`relying_party\` turns a row off reaches its \`expected\` verdict only in a
validator configured that way; pasted into the page, it reads as it would under
the earlier rules.

| file | vectors |
|---|---|
${rows.join('\n')}

No private key is included; none is needed to verify. Generated ${generated_at}.
Every run mints fresh keys, so the files change on every run and are checked in as
a snapshot, not as a fixed point.
`);
console.log(`vectors written to docs/draft/vectors/ (${Object.keys(files).length} files)`);
