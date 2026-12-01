/**
 * The test vectors of §16.3 for draft-tonyai-a2a-trust-04, passing and
 * failing, built by the same code paths the page uses and checked as they are
 * built: a vector whose outcome differs from the one it states is an error
 * here, never a file.
 *
 * Five forms:
 *   chain      a whole chain document, the relying party's settings where a
 *              case needs one (§3.1 rows), and the verdict it must reach
 *   attestation-time  a signer revocation entry and a time of attestation:
 *              whether the attestation stands (§9.4)
 *   registry   requests the Registry must refuse (§12.1, §12.4)
 *   webauthn   (inside the chain form) policies signed in the §9.3 form
 *   delegated  §10.6 requests: certificate, token, proof, and the result of
 *              each, in order
 *
 * No private key is in any vector. Signatures are verified, never compared.
 */
import { buildDefaultDocument, templateFor } from '../src/defaults.js';
import { runPipeline, DRAFT } from '../src/pipeline.js';
import { canonicalize } from '../src/canonical.js';
import {
  parseCertificate, parseTemplateExtension, parseSpawnExtension, serialHex, spiffeIdOf, OID,
  WEBAUTHN_OWNER_KP_OID, subjectCN, TRUST_DOMAIN,
} from '../src/x509.js';
import {
  spawnAcrossOrganizations, childOf, parentOf, issueRaw, setInForcePolicy, reissueThroughRegistry, resignPolicy, publishRegistryState,
} from '../src/scenarios.js';
import { entryPreimage } from '../src/audit-chain.js';
import { Registry, issueCertificate, toPem, generateKeyPair, newAgentId } from '../src/mint.js';
import { privateKeyFromPem, signBody, contentHash, SIGNATURE_ROWS } from '../src/crypto-sign.js';
import { assertSignerNotRevoked } from '../src/bounds.js';
import { DelegationLayer, RelyingParty, dpopProof, DELEGATION_ISSUER, RP_AUDIENCE, CHECK_OF_CODE } from '../src/delegation.js';
import { heldAgentKey } from '../src/keystore.js';
import { WEBAUTHN_CONFIG } from '../src/webauthn.js';
import { replaceExtension, resign } from '../tests/support/cert-surgery.js';
import { webauthnOwnerSig } from '../tests/support/webauthn.js';
import { Extension } from 'pkijs';

const DAYS = ['MO', 'TU', 'WE', 'TH', 'FR', 'SA', 'SU'];
const ALL_WEEK = 'MO,TU,WE,TH,FR,SA,SU 00:00-00:00';
const NO_RSA = SIGNATURE_ROWS.filter((r) => r !== 'RSA');
const DRAFT03_TEMPLATE_OID = '2.25.318754453516410815925104555075461256891';

/** Every member a chain document may carry, with no private key. */
function publicDocument(d) {
  const node = (n) => ({
    role: n.role, cert_pem: n.cert_pem, metadata: n.metadata,
    ...(n.requested_scopes ? { requested_scopes: n.requested_scopes } : {}),
    ...(n.attestation ? { attestation: n.attestation } : {}),
  });
  const authority = (a) => ({ common_name: a.common_name, cert_pem: a.cert_pem });
  return {
    chain: d.chain.map(node),
    authorities: {
      owner: authority(d.authorities.owner), pa: authority(d.authorities.pa),
      ...(d.authorities.other_owners ? { other_owners: d.authorities.other_owners.map(authority) } : {}),
    },
    ...(d.policy ? { policy: d.policy } : {}),
    policies: d.policies,
    ...('current_policy_version' in d ? { current_policy_version: d.current_policy_version } : {}),
    ...(d.grant ? { grant: d.grant } : {}),
    crl: d.crl,
    audit: d.audit,
  };
}

const preimages = (d) => ({
  agent_template_parent: canonicalize(parseTemplateExtension(parseCertificate(parentOf(d).cert_pem))),
  agent_template_child: canonicalize(parseTemplateExtension(parseCertificate(childOf(d).cert_pem))),
  agent_spawn_child: canonicalize(parseSpawnExtension(parseCertificate(childOf(d).cert_pem))),
  ...(d.policy ? { policy_body: canonicalize(d.policy.body) } : {}),
  policies_in_force: (d.policies ?? []).map((p) => canonicalize(p.body)),
  ...(d.grant ? { grant_body: canonicalize(d.grant.body) } : {}),
  audit_entries: d.audit.chain.map(entryPreimage),
});

export async function buildVectors({ now = new Date() } = {}) {
  const base = await buildDefaultDocument({ now });
  const rsaBase = await buildDefaultDocument({ now, signerKeyType: 'RSA', withAttestations: true });
  const clone = (d = base) => structuredClone(d);
  const files = {};
  const add = (file, v) => { (files[file] ??= []).push(v); };

  /** A chain vector: validated as published, and it must reach `expect`. */
  async function chain(file, { name, section, description, from = base, mutate, rows, expect }) {
    const d = clone(from);
    if (mutate) await mutate(d);
    const document = publicDocument(d);
    const r = await runPipeline({ document: structuredClone(document), now, ...(rows ? { signatureRows: rows } : {}) });
    const got = r.verdict === 'PASS' ? { verdict: 'PASS' } : { verdict: 'DENY', error_code: r.error_code, draft_section: r.draft_section };
    if (JSON.stringify(got) !== JSON.stringify(expect)) {
      throw new Error(`vector "${name}" reached ${JSON.stringify(got)}, not ${JSON.stringify(expect)}`);
    }
    add(file, { name, section, description, ...(rows ? { relying_party: { signature_rows: rows } } : {}), document, expected: expect });
  }
  const deny = (error_code, draft_section) => ({ verdict: 'DENY', error_code, draft_section });
  const PASS = { verdict: 'PASS' };

  // ── 01, 02: the two passing chains ────────────────────────────────────────
  const single = clone();
  const cross = clone();
  await spawnAcrossOrganizations(cross, {}, { now });
  for (const [file, d, description] of [
    ['01-single-organization.json', single, 'One Registry, a root orchestrator, one child spawned from it, and a dual-signed policy narrowing the child within its ceiling.'],
    ['02-cross-organization-grant.json', cross, 'The same chain with the child re-issued under partner-org and a grant from partner-org to playground-org (§13.2), signed by the grantor\'s Owner and Policy Authority.'],
  ]) {
    const document = publicDocument(d);
    const r = await runPipeline({ document: structuredClone(document), now });
    if (r.verdict !== 'PASS') throw new Error(`${file} does not validate: ${r.error_code}`);
    files[file] = { description, document, jcs_preimages: preimages(d), expected: { verdict: 'PASS', stages: r.stages.map((s) => [s.n, s.section, s.result]) } };
  }

  // ── 03: the certificate profile — the -04 OIDs and the SPIFFE ID ─────────
  const F3 = '03-certificate-profile.json';
  await chain(F3, { name: 'a -03 certificate is refused', section: '17.1, 7.1',
    description: 'The child\'s Agent Template extension carried under -03\'s OID, 2.25.318754453516410815925104555075461256891, which -04 no longer recognizes: an unrecognized critical extension (RFC 5280 §4.2).',
    mutate: async (d) => {
      const cert = parseCertificate(childOf(d).cert_pem);
      const ext = cert.extensions.find((e) => e.extnID === '1.3.6.1.4.1.67648.1');
      replaceExtension(cert, '1.3.6.1.4.1.67648.1', new Extension({ extnID: DRAFT03_TEMPLATE_OID, critical: true,
        extnValue: ext.extnValue.valueBlock.valueHexView.slice().buffer }));
      childOf(d).cert_pem = await resign(cert, d.chain[0].key_pem);
    },
    expect: deny('ERR_UNKNOWN_CRITICAL_EXT', '7.1') });
  for (const [name, uris, code, section] of [
    ['SPIFFE ID missing', () => [], 'ERR_SPIFFE_ID', '7.1'],
    ['SPIFFE ID duplicated', (id) => [`spiffe://${TRUST_DOMAIN}/agent/${id}`, `spiffe://${TRUST_DOMAIN}/agent/${id}`], 'ERR_SPIFFE_ID', '7.1'],
    ['SPIFFE ID in another trust domain', (id) => [`spiffe://example.org/agent/${id}`], 'ERR_SPIFFE_ID', '7.1'],
    ['SPIFFE ID naming another agent', (id, other) => [`spiffe://${TRUST_DOMAIN}/agent/${other}`], 'ERR_SPIFFE_ID_MISMATCH', '7.2'],
  ]) {
    await chain(F3, { name, section,
      description: `The child's certificate, issued by the CA, with ${name.replace('SPIFFE ID ', 'its SPIFFE ID ')}.`,
      mutate: (d) => issueRaw(d, childOf(d), { notBefore: now, uris: uris(childOf(d).metadata.agent_id, parentOf(d).metadata.agent_id) }),
      expect: deny(code, section) });
  }

  // ── 04: time windows ─────────────────────────────────────────────────────
  const F4 = '04-time-windows.json';
  const notToday = `${DAYS[((now.getUTCDay() + 6) % 7 + 3) % 7]} 00:00-00:00`;
  await chain(F4, { name: 'inside its hours', section: '8.4',
    description: `The acting agent's policy in force carries Hours ["${ALL_WEEK}"] in UTC.`,
    mutate: (d) => setInForcePolicy(d, childOf(d).metadata.agent_id, { hours: [ALL_WEEK], hours_zone: 'UTC' }),
    expect: PASS });
  await chain(F4, { name: 'a call outside its hours', section: '8.4',
    description: `The acting agent's policy in force carries Hours ["${notToday}"] in UTC, a day other than the one generated_at falls on.`,
    mutate: (d) => setInForcePolicy(d, childOf(d).metadata.agent_id, { hours: [notToday], hours_zone: 'UTC' }),
    expect: deny('ERR_OUTSIDE_HOURS', '8.4') });
  await chain(F4, { name: 'a lowercase weekday', section: '8.4',
    description: 'The parent\'s certificate, issued by the CA, carries AllowedHours ["mo 08:00-18:00"]: a weekday in a window MUST be uppercase.',
    mutate: (d) => issueRaw(d, parentOf(d), { notBefore: now, template: { allowed_hours: ['mo 08:00-18:00'], allowed_hours_zone: 'UTC' } }),
    expect: deny('ERR_HOURS_INVALID', '8.4') });
  await chain(F4, { name: 'HoursZone differs from AllowedHoursZone', section: '8.4',
    description: 'The child\'s template carries AllowedHours in UTC; its policy in force carries Hours in America/Denver.',
    mutate: async (d) => {
      await reissueThroughRegistry(d, childOf(d), { allowed_hours: [ALL_WEEK], allowed_hours_zone: 'UTC' }, { now });
      await setInForcePolicy(d, childOf(d).metadata.agent_id, { hours: [ALL_WEEK], hours_zone: 'America/Denver' });
    },
    expect: deny('ERR_HOURS_ZONE_MISMATCH', '8.4') });

  // ── 05: signers, rules, lifecycle ────────────────────────────────────────
  const F5 = '05-signers-and-rules.json';
  await chain(F5, { name: 'an RSA signer at a relying party with RSA turned off', section: '3.1', from: rsaBase,
    description: 'The Owner and Policy Authority hold RSA-3072 keys; the relying party supports only the P-256, Ed25519 and P-384 rows of Table 2. A policy they signed is refused.',
    mutate: (d) => { for (const n of d.chain) delete n.attestation; }, rows: NO_RSA,
    expect: deny('ERR_SIGNATURE_ALGORITHM', '3.1') });
  await chain(F5, { name: 'an attestation the current rules refuse', section: '12.1', from: rsaBase,
    description: 'Each agent node carries the attestation its certificate was issued from, signed with RSA keys; the relying party has turned RSA off. Not grandfathered.',
    rows: NO_RSA, expect: deny('ERR_NOT_GRANDFATHERED', '12.1') });
  await chain(F5, { name: 'the same document under the earlier rules', section: '12.1', from: rsaBase,
    description: 'The same RSA-attested document at a relying party supporting every row: it passes, which is what the rule change takes away.',
    expect: PASS });
  await chain(F5, { name: 'a DELETED template\'s certificate', section: '12.4, 14',
    description: 'The parent\'s template was DISABLED and then DELETED; its last certificate is revoked in crl.certificates and recorded in crl.deleted.',
    mutate: async (d) => {
      const registry = await Registry.fromDocument(d, { now });
      const parent = parentOf(d).metadata.agent_id;
      await registry.disableTemplate(parent, { now });
      const later = new Date(now.getTime() + 25 * 3600_000);
      await registry.deleteTemplate(parent, { now: later });
      d.crl = { ...d.crl, certificates: registry.certificateRevocations, deleted: registry.deletions };
    },
    expect: deny('ERR_AGENT_REVOKED', '14') });

  // ── 06: document encoding ────────────────────────────────────────────────
  const F6 = '06-encoding.json';
  await chain(F6, { name: 'an integer above 2^53 - 1', section: '3',
    description: 'The policy update, dual-signed, carries version 9007199254740992.',
    mutate: async (d) => { d.policy.body.version = 2 ** 53; await resignPolicy(d); },
    expect: deny('ERR_INTEGER_RANGE', '3') });
  await chain(F6, { name: 'IssuedAt too far in the future', section: '11.4',
    description: 'The policy update, dual-signed, is dated 61 seconds after generated_at: more than the 60-second freshness window.',
    mutate: async (d) => { d.policy.body.issued_at = new Date(Math.floor((now.getTime() + 61_000) / 1000) * 1000).toISOString().replace('.000Z', 'Z'); await resignPolicy(d); },
    expect: deny('ERR_POLICY_EXPIRED', '11.4') });
  await chain(F6, { name: 'policy version 0 is accepted', section: '3, 11.4',
    description: 'The policy update carries version 0 and no version is in force: 0 is inside 0 to 2^53 - 1.',
    mutate: async (d) => { d.policy.body.version = 0; d.current_policy_version = null; await resignPolicy(d); },
    expect: PASS });

  // ── 07: the WebAuthn form of the Owner signature ─────────────────────────
  const F7 = '07-webauthn-owner.json';
  const credential = await generateKeyPair();
  const caCert = parseCertificate(base.chain[0].cert_pem);
  const webauthnOwnerPem = await toPem(await issueCertificate({
    commonName: base.authorities.owner.common_name, subjectPublicKey: credential.publicKey,
    issuer: { commonName: subjectCN(caCert), privateKey: await privateKeyFromPem(base.chain[0].key_pem) },
    notBefore: now, notAfter: new Date(now.getTime() + 3600_000), extKeyUsage: [OID.clientAuth, WEBAUTHN_OWNER_KP_OID],
  }));
  const withAuthenticator = (ownerSig) => async (d) => {
    d.authorities.owner = { common_name: d.authorities.owner.common_name, cert_pem: webauthnOwnerPem };
    const paKey = await privateKeyFromPem(d.authorities.pa.key_pem);
    const sign = async (body) => ({ body, owner_sig: await ownerSig(body), pa_sig: await signBody(body, paKey), content_hash: await contentHash(body) });
    d.policy = await sign(d.policy.body);
    d.policies = await Promise.all(d.policies.map((p) => sign(p.body)));
  };
  const webauthnNote = `Origin ${WEBAUTHN_CONFIG.origin}, relying party identifier ${WEBAUTHN_CONFIG.rpId}. The Owner certificate carries the WebAuthn Owner key purpose 1.3.6.1.4.1.67648.3.`;
  await chain(F7, { name: 'a WebAuthn-form Owner signature', section: '9.3',
    description: `Every policy's owner_sig is in the WebAuthn form, made by a software authenticator with user presence and verification. ${webauthnNote}`,
    mutate: withAuthenticator((body) => webauthnOwnerSig(body, credential.privateKey)), expect: PASS });
  await chain(F7, { name: 'a duplicate member in clientDataJSON', section: '9.3, 3',
    description: `The client data carries crossOrigin twice ("true", then "false"); a parser keeping the last would pass check 3. ${webauthnNote}`,
    mutate: withAuthenticator(async (body) => {
      const challenge = Buffer.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonicalize(body))))).toString('base64url');
      return webauthnOwnerSig(body, credential.privateKey, {
        clientDataText: `{"type":"webauthn.get","challenge":"${challenge}","origin":"${WEBAUTHN_CONFIG.origin}","crossOrigin":true,"crossOrigin":false}` });
    }),
    expect: deny('ERR_DUPLICATE_MEMBER', '3') });
  await chain(F7, { name: 'a Table 2 signature under a WebAuthn Owner certificate', section: '9.3',
    description: `owner_sig is a plain ECDSA r||s signature, but the Owner certificate carries the WebAuthn key purpose. ${webauthnNote}`,
    mutate: withAuthenticator((body) => signBody(body, credential.privateKey)), expect: deny('ERR_WEBAUTHN_SIG', '9.3') });

  // ── 08: the time of attestation (§9.4) ───────────────────────────────────
  const T = new Date(Math.floor(now.getTime() / 1000) * 1000);
  const at = (ms) => new Date(T.getTime() + ms).toISOString();
  const cases = [
    ['revoked after the attestation, not for key compromise', { revoked_at: at(30 * 60_000), reason: 'superseded' }, true],
    ['revoked before the attestation', { revoked_at: at(-60_000), reason: 'superseded' }, false],
    ['key compromise, invalidity date after the attestation', { revoked_at: at(30 * 60_000), reason: 'keyCompromise', invalidity_date: at(10 * 60_000) }, true],
    ['key compromise, invalidity date at the attestation', { revoked_at: at(30 * 60_000), reason: 'keyCompromise', invalidity_date: at(0) }, false],
    ['key compromise with no invalidity date', { revoked_at: at(30 * 60_000), reason: 'keyCompromise' }, false],
  ].map(([name, entry, stands]) => {
    const full = { serial: '0a', ...entry };
    let got = true;
    try { assertSignerNotRevoked({ serial: '0a', signers: [full], at: T, label: 'Owner' }); } catch { got = false; }
    if (got !== stands) throw new Error(`attestation-time case "${name}" gave ${got}`);
    return { name, signer_revocation: full, attestation_stands: stands };
  });
  files['08-time-of-attestation.json'] = {
    description: 'A signer certificate\'s revocation entry (serial, revoked_at, an RFC 5280 reason, and for a key compromise optionally the invalidity date) against a time of attestation; whether the attestation stands (§9.4).',
    time_of_attestation: T.toISOString(), cases,
  };

  // ── 09: what the Registry must refuse ────────────────────────────────────
  const registry = await Registry.create({ now });
  const deletedKeys = await generateKeyPair();
  const deletedTemplate = templateFor({ subject: newAgentId(), scopes: ['read:events'], ttlSeconds: 3600 });
  await registry.issue(await registry.attest(deletedTemplate), { now, subjectKeys: deletedKeys });
  await registry.disableTemplate(deletedTemplate.subject, { now });
  await registry.deleteTemplate(deletedTemplate.subject, { now: new Date(now.getTime() + 2 * 3600_000) });
  const refusedBy = async (fn) => { try { await fn(); return null; } catch (e) { return e.code; } };
  const sameSubject = await refusedBy(() => registry.attest(templateFor({ subject: deletedTemplate.subject, scopes: ['read:events'] })));
  const sameKey = await refusedBy(async () => registry.issue(await registry.attest(templateFor({ subject: newAgentId(), scopes: ['read:events'] })), { subjectKeys: deletedKeys }));
  const rsaRegistry = await Registry.create({ now, signerKeyType: 'RSA' });
  const rsaAttested = await rsaRegistry.attest(templateFor({ subject: newAgentId(), scopes: ['read:events'] }));
  await rsaRegistry.issue(rsaAttested, { now });
  const revoked = await rsaRegistry.applyRules({ rows: NO_RSA, now });
  const renewal = await refusedBy(() => rsaRegistry.issue(rsaAttested, { now }));
  if (sameSubject !== 'ERR_DELETED_REUSE' || sameKey !== 'ERR_DELETED_REUSE' || renewal !== 'ERR_NOT_GRANDFATHERED' || revoked.length !== 1) {
    throw new Error(`registry vectors: ${sameSubject} ${sameKey} ${renewal} ${revoked.length}`);
  }
  files['09-registry.json'] = {
    description: 'Requests the Registry must refuse.',
    cases: [
      { name: 'a new template with a DELETED Subject', section: '12.4', deleted: registry.deletions,
        request: { attest_template_with_subject: deletedTemplate.subject }, expected: { refused: 'ERR_DELETED_REUSE' } },
      { name: 'a certificate for a DELETED template\'s last key', section: '12.4', deleted: registry.deletions,
        request: { issue_for_public_key_spki_base64: Buffer.from(await crypto.subtle.exportKey('spki', deletedKeys.publicKey)).toString('base64') },
        expected: { refused: 'ERR_DELETED_REUSE' } },
      { name: 'a renewal from an attestation the current rules refuse', section: '12.1',
        request: { attestation_signed_with: 'RSA-3072 Owner and Policy Authority keys', rules: { signature_rows: NO_RSA } },
        expected: { refused: 'ERR_NOT_GRANDFATHERED', certificates_revoked: 'every live certificate issued under the attestation (privilegeWithdrawn)' } },
    ],
  };

  // ── 10: delegated requests (§10.6) ───────────────────────────────────────
  const layer = await DelegationLayer.create();
  const agent = (node) => ({ id: node.metadata.agent_id, certPem: node.cert_pem, signingKey: heldAgentKey(node.cert_pem) });
  const parent = agent(parentOf(base));
  const child = agent(childOf(base));
  for (const a of [parent, child]) layer.register(`client:${a.id}`, a.id);
  const htu = `${RP_AUDIENCE}/events`;
  const token = (a, o = {}) => layer.issueToken({ person: 'person-1', certPem: a.certPem, clientId: `client:${a.id}`, now, ...o });
  const proof = (a, t, o = {}) => dpopProof({ signingKey: a.signingKey, certPem: a.certPem, htm: 'GET', htu, token: t, now, ...o });
  const rp = () => new RelyingParty({ caPem: base.chain[0].cert_pem, crl: base.crl,
    issuers: { [DELEGATION_ISSUER]: layer.relyingPartyConfig() }, startedAt: new Date(now.getTime() - 60_000) });
  const outcome = async (party, a, t, p) => {
    try { await party.validate({ certPem: a.certPem, token: t, proof: p, htm: 'GET', htu, now }); return { result: 'ACCEPTED' }; } catch (e) {
      return { result: 'REFUSED', error_code: e.code, check: CHECK_OF_CODE[e.code] ?? null };
    }
  };
  const requests = async (name, section, description, steps, expect) => {
    const party = rp();
    const presented = [];
    const got = [];
    for (const [a, t, p] of steps) {
      presented.push({ certificate: a.certPem, token: t, dpop_proof: p, htm: 'GET', htu });
      got.push(await outcome(party, a, t, p));
    }
    if (JSON.stringify(got) !== JSON.stringify(expect)) throw new Error(`delegated vector "${name}" gave ${JSON.stringify(got)}`);
    return { name, section, description, requests: presented, expected: expect };
  };
  const tP = await token(parent);
  const pP = await proof(parent, tP);
  const tNone = await token(parent, { header: { alg: 'none' } });
  const tLong = await token(parent, { claims: { exp: Math.floor(parseCertificate(parent.certPem).notAfter.value.getTime() / 1000) + 3600 } });
  const refusedAt = (n, code) => [{ result: 'REFUSED', error_code: code, check: n }];
  files['10-delegated-requests.json'] = {
    description: 'Delegated requests (§10.6): each presents an agent certificate, a Delegation Token and a DPoP proof (RFC 9449) for GET htu, to a relying party configured as `relying_party`. Requests in one case go to the same relying party in order. Validate as of generated_at.',
    relying_party: {
      trust_anchor: base.chain[0].cert_pem, audience: RP_AUDIENCE, crl: base.crl,
      issuers: { [DELEGATION_ISSUER]: { alg: 'ES256', public_jwk: await crypto.subtle.exportKey('jwk', layer.keys.publicKey),
        client_claim: 'client_id', registrations: Object.fromEntries(layer.registrations) } },
      proof_window_seconds: 60, started_at: new Date(now.getTime() - 60_000).toISOString(),
    },
    cases: [
      await requests('a valid bound token', '10.6', 'The parent presents its own token with its own proof.', [[parent, tP, pP]], [{ result: 'ACCEPTED' }]),
      await requests('a token presented by a different agent', '10.6', 'The child presents its parent\'s token with a valid proof of its own key: the token is not bound to its certificate.',
        [[child, tP, await proof(child, tP)]], refusedAt(4, 'ERR_DELEGATION_BINDING')),
      await requests('a replayed proof', '10.6', 'The parent\'s request, then the same token and the same proof again.',
        [[parent, tP, pP], [parent, tP, pP]], [{ result: 'ACCEPTED' }, ...refusedAt(2, 'ERR_DELEGATION_POSSESSION')]),
      await requests('alg none', '10.6', 'A token whose header names alg "none" and carries no signature.',
        [[parent, tNone, await proof(parent, tNone)]], refusedAt(3, 'ERR_DELEGATION_TOKEN')),
      await requests('a token outliving its certificate', '10.6', 'A token, validly signed by the issuer, whose exp is an hour after the certificate\'s notAfter.',
        [[parent, tLong, await proof(parent, tLong)]], refusedAt(6, 'ERR_DELEGATION_LIFETIME')),
    ],
  };

  // ── 11: grant revocation followed by delegated requests (§13.4, §10.6) ──
  const transition = clone(cross);
  const grantLayer = await DelegationLayer.create();
  const grantParent = agent(parentOf(transition)), grantChild = agent(childOf(transition));
  for (const a of [grantParent, grantChild]) grantLayer.register(`client:${a.id}`, a.id);
  const grantTokens = new Map();
  for (const a of [grantParent, grantChild]) {
    grantTokens.set(a.id, await grantLayer.issueToken({ person: 'person-1', certPem: a.certPem, clientId: `client:${a.id}`, now }));
  }
  const before = publicDocument(transition);
  const grantConfig = {
    trust_anchor: before.chain[0].cert_pem, audience: RP_AUDIENCE,
    issuers: { [DELEGATION_ISSUER]: { alg: 'ES256',
      public_jwk: await crypto.subtle.exportKey('jwk', grantLayer.keys.publicKey),
      client_claim: 'client_id', registrations: Object.fromEntries(grantLayer.registrations) } },
    proof_window_seconds: 60, started_at: new Date(now.getTime() - 60_000).toISOString(),
  };
  // Replay the exported public configuration, not private generator state.
  const publicKey = await crypto.subtle.importKey('jwk',
    grantConfig.issuers[DELEGATION_ISSUER].public_jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  const party = new RelyingParty({ caPem: grantConfig.trust_anchor, crl: structuredClone(before.crl),
    audience: grantConfig.audience, startedAt: new Date(grantConfig.started_at),
    issuers: { [DELEGATION_ISSUER]: { publicKey, alg: 'ES256', clientClaim: 'client_id',
      registrations: new Map(Object.entries(grantConfig.issuers[DELEGATION_ISSUER].registrations)) } } });
  const request = async (a, expected) => {
    const t = grantTokens.get(a.id), p = await proof(a, t);
    const actual = await outcome(party, a, t, p);
    if (JSON.stringify(actual) !== JSON.stringify(expected)) throw new Error(`grant transition: ${JSON.stringify(actual)} != ${JSON.stringify(expected)}`);
    return { certificate: a.certPem, token: t, dpop_proof: p, htm: 'GET', htu, expected };
  };
  const accepted = { result: 'ACCEPTED' };
  const priorRequests = [await request(grantChild, accepted), await request(grantParent, accepted)];
  const grantRegistry = await Registry.fromDocument(transition, { now });
  const grantId = transition.grant.body.grant_id;
  const serials = await grantRegistry.revokeGrant(grantId, { now });
  publishRegistryState(transition, grantRegistry);
  const childSerial = serialHex(parseCertificate(grantChild.certPem)), parentSerial = serialHex(parseCertificate(grantParent.certPem));
  if (serials.length !== 1 || serials[0] !== childSerial || serials.includes(parentSerial)
    || !transition.crl.certificates.some(e => e.serial === childSerial && e.reason === 'privilegeWithdrawn')) throw new Error('grant transition: incorrect certificate revocation');
  const after = publicDocument(transition);
  // Explicit state refresh; same relying party and proof replay cache.
  party.crl = structuredClone(after.crl);
  const laterRequests = [await request(grantChild, { result: 'REFUSED', error_code: 'ERR_DELEGATION_IDENTITY', check: 1 }),
    await request(grantParent, accepted)];
  let spawnError;
  try { await reissueThroughRegistry(transition, childOf(transition), {}, { now, grant: transition.grant }); }
  catch (e) { spawnError = e.code; }
  if (spawnError !== 'ERR_GRANT_REVOKED') throw new Error(`grant transition: new spawn returned ${spawnError}`);
  files['11-grant-revocation-delegation.json'] = {
    description: 'Grant revocation and delegated requests (§13.4, §10.6) with explicit revocation-state refresh, fresh DPoP proofs and unchanged tokens; the parent remains authorized because it was not issued under the revoked grant. Does not measure propagation delay.',
    relying_party: grantConfig, grant_id: grantId,
    before: { document: before, requests: priorRequests },
    transition: { action: 'revoke_grant', expected_revoked_serials: [childSerial], unaffected_serial: parentSerial },
    after: { document: after, requests: laterRequests, new_spawn_expected: { refused: 'ERR_GRANT_REVOKED' } },
  };

  return { draft: DRAFT, generated_at: now.toISOString(), files };
}
