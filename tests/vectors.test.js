/**
 * Row 14 — §16.3: "Implementations MUST provide test vectors -- concrete
 * examples of valid and invalid template chains -- for conformance
 * validation."
 *
 * The builder checks every vector as it builds it; this asserts the set is
 * the one the row names, passing and failing, and that none carries a private
 * key.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { buildVectors } from '../scripts/build-vectors.mjs';

let built;
beforeAll(async () => { built = await buildVectors(); }, 180_000);

const chainVectors = () => Object.values(built.files).filter(Array.isArray).flat();
const named = (name) => chainVectors().find((v) => v.name === name);

describe('§16.3 — the -04 vectors', () => {
  it('claim -04', () => expect(built.draft).toBe('draft-tonyai-a2a-trust-04'));
  it('are the files the README lists', () => {
    expect(Object.keys(built.files).sort()).toEqual([
      '01-single-organization.json', '02-cross-organization-grant.json', '03-certificate-profile.json',
      '04-time-windows.json', '05-signers-and-rules.json', '06-encoding.json', '07-webauthn-owner.json',
      '08-time-of-attestation.json', '09-registry.json', '10-delegated-requests.json', '11-grant-revocation-delegation.json',
    ]);
  });
  for (const [name, code] of [
    ['a -03 certificate is refused', 'ERR_UNKNOWN_CRITICAL_EXT'],
    ['SPIFFE ID missing', 'ERR_SPIFFE_ID'], ['SPIFFE ID duplicated', 'ERR_SPIFFE_ID'],
    ['SPIFFE ID in another trust domain', 'ERR_SPIFFE_ID'], ['SPIFFE ID naming another agent', 'ERR_SPIFFE_ID_MISMATCH'],
    ['a lowercase weekday', 'ERR_HOURS_INVALID'], ['a call outside its hours', 'ERR_OUTSIDE_HOURS'],
    ['HoursZone differs from AllowedHoursZone', 'ERR_HOURS_ZONE_MISMATCH'],
    ['an RSA signer at a relying party with RSA turned off', 'ERR_SIGNATURE_ALGORITHM'],
    ['an attestation the current rules refuse', 'ERR_NOT_GRANDFATHERED'],
    ['a DELETED template\'s certificate', 'ERR_AGENT_REVOKED'],
    ['an integer above 2^53 - 1', 'ERR_INTEGER_RANGE'], ['IssuedAt too far in the future', 'ERR_POLICY_EXPIRED'],
    ['a duplicate member in clientDataJSON', 'ERR_DUPLICATE_MEMBER'],
    ['a Table 2 signature under a WebAuthn Owner certificate', 'ERR_WEBAUTHN_SIG'],
  ]) {
    it(`refusing: ${name} → ${code}`, () => expect(named(name)?.expected.error_code).toBe(code));
  }
  for (const name of ['inside its hours', 'policy version 0 is accepted', 'a WebAuthn-form Owner signature',
    'the same document under the earlier rules']) {
    it(`passing: ${name}`, () => expect(named(name)?.expected.verdict).toBe('PASS'));
  }
  it('the undated key compromise: the attestation does not stand', () => {
    const c = built.files['08-time-of-attestation.json'].cases.find((x) => x.name === 'key compromise with no invalidity date');
    expect(c.signer_revocation).not.toHaveProperty('invalidity_date');
    expect(c.attestation_stands).toBe(false);
  });
  it('a DELETED Subject or key reused is refused at the Registry', () => {
    const codes = built.files['09-registry.json'].cases.map((c) => c.expected.refused);
    expect(codes).toEqual(['ERR_DELETED_REUSE', 'ERR_DELETED_REUSE', 'ERR_NOT_GRANDFATHERED']);
  });
  it('§10.6: a valid bound token, another agent\'s, a replayed proof, alg none, a token outliving its certificate', () => {
    const cases = Object.fromEntries(built.files['10-delegated-requests.json'].cases.map((c) => [c.name, c.expected]));
    expect(cases['a valid bound token']).toEqual([{ result: 'ACCEPTED' }]);
    expect(cases['a token presented by a different agent'][0]).toMatchObject({ check: 4 });
    expect(cases['a replayed proof'].map((r) => r.result)).toEqual(['ACCEPTED', 'REFUSED']);
    expect(cases['alg none'][0]).toMatchObject({ check: 3 });
    expect(cases['a token outliving its certificate'][0]).toMatchObject({ check: 6 });
  });
  it('§13.4 and §10.6: refreshed grant revocation refuses only the affected delegated request', () => {
    const v = built.files['11-grant-revocation-delegation.json'];
    expect(v.before.requests.map(r => r.expected.result)).toEqual(['ACCEPTED', 'ACCEPTED']);
    expect(v.after.requests.map(r => r.expected)).toEqual([
      { result: 'REFUSED', error_code: 'ERR_DELEGATION_IDENTITY', check: 1 }, { result: 'ACCEPTED' },
    ]);
    expect(v.after.requests.map(r => r.token)).toEqual(v.before.requests.map(r => r.token));
    expect(v.after.requests[0].dpop_proof).not.toBe(v.before.requests[0].dpop_proof);
    expect(v.after.document.crl.grants).toContain(v.grant_id);
    expect(v.after.new_spawn_expected.refused).toBe('ERR_GRANT_REVOKED');
  });
  it('carry no private key', () => {
    const text = JSON.stringify(built);
    expect(text).not.toMatch(/PRIVATE KEY/);
    expect(text).not.toMatch(/"key_pem"/);
    expect(text).not.toMatch(/"d":"/);
  });
});
