import test from 'node:test';
import assert from 'node:assert/strict';
import { applyVerifiedClaims, verifySdJwtVc, SdJwtError } from './sdjwt.mjs';
import { bytesToBase64Url } from './encoding.mjs';
import { KenriLocalClient } from '../sdk-ts/index.mjs';

const ISS = 'https://issuer.example';
const NOW = Date.parse('2026-12-31T00:00:00Z');
const T = NOW / 1000;
const BINDING = { audience: 'https://verifier.example', nonce: 'nonce-123' };
const { subtle } = globalThis.crypto;

const encode = (value) => bytesToBase64Url(new TextEncoder().encode(JSON.stringify(value)));
const digest = async (text) => bytesToBase64Url(await subtle.digest('SHA-256', new TextEncoder().encode(text)));

async function keyPair() {
  const pair = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  return { privateKey: pair.privateKey, jwk: await subtle.exportKey('jwk', pair.publicKey) };
}

async function jwt(privateKey, header, payload) {
  const input = `${encode(header)}.${encode(payload)}`;
  const signature = await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, new TextEncoder().encode(input));
  return `${input}.${bytesToBase64Url(signature)}`;
}

const issuer = await keyPair();
const holder = await keyPair();

const disclose = (...parts) => encode(parts);

/** Issue and present a credential. Each option overrides one part of a valid presentation. */
async function present({
  payload = {},
  header = {},
  disclosures,
  signWith = issuer.privateKey,
  kbPayload = {},
  kbHeader = {},
  kbSignWith = holder.privateKey,
  keyBinding = true,
} = {}) {
  const income = disclose('salt-1', 'annual_family_income', 250000);
  const dob = disclose('salt-2', 'dob', '2007-01-01');
  const shown = disclosures ?? [income, dob];
  const body = {
    iss: ISS,
    vct: 'urn:example:income',
    exp: T + 3600,
    nbf: T - 3600,
    cnf: { jwk: holder.jwk },
    _sd_alg: 'sha-256',
    _sd: [await digest(income), await digest(dob)],
    ...payload,
  };
  const issuerJwt = await jwt(signWith, { alg: 'ES256', typ: 'dc+sd-jwt', ...header }, body);
  const presented = [issuerJwt, ...shown, ''].join('~');
  if (!keyBinding) return presented;
  const kb = await jwt(kbSignWith, { alg: 'ES256', typ: 'kb+jwt', ...kbHeader }, {
    aud: BINDING.audience,
    nonce: BINDING.nonce,
    iat: T,
    sd_hash: await digest(presented),
    ...kbPayload,
  });
  return presented + kb;
}

const verify = (presentation, options = {}) =>
  verifySdJwtVc(presentation, { trustedIssuers: { [ISS]: issuer.jwk }, keyBinding: BINDING, now: NOW, ...options });

const rejects = (presentation, code, options) =>
  assert.rejects(verify(presentation, options), (err) => err instanceof SdJwtError && err.code === code);

test('a valid key-bound presentation reveals its claims without any network call', async (t) => {
  t.mock.method(globalThis, 'fetch', () => assert.fail('verification must not make requests'));
  const result = await verify(await present());
  assert.equal(result.issuer, ISS);
  assert.equal(result.keyBound, true);
  assert.equal(result.claims.annual_family_income, 250000);
  assert.equal(result.claims.dob, '2007-01-01');
  assert.equal(result.claims._sd, undefined);
  assert.ok(Object.isFrozen(result.claims));
});

test('a withheld claim is not revealed', async () => {
  const result = await verify(await present({ disclosures: [disclose('salt-2', 'dob', '2007-01-01')] }));
  assert.equal(result.claims.annual_family_income, undefined);
});

test('tampered, repeated and unreferenced disclosures are rejected', async () => {
  const dob = disclose('salt-2', 'dob', '2007-01-01');
  await rejects(await present({ disclosures: [disclose('salt-1', 'annual_family_income', 1)] }), 'bad_disclosure');
  await rejects(await present({ disclosures: [dob, dob] }), 'bad_disclosure');
  await rejects(await present({ payload: { _sd: [await digest(dob), await digest(dob)] }, disclosures: [dob] }), 'bad_disclosure');
});

test('a disclosure cannot overwrite a signed claim or supply a protected one', async () => {
  for (const [name, value] of [['region', 'other'], ['exp', T + 99999], ['status', {}], ['_sd', []], ['...', 'x']]) {
    const extra = disclose('s', name, value);
    await rejects(
      await present({ payload: { region: 'IN', _sd: [await digest(extra)] }, disclosures: [extra] }),
      'bad_disclosure',
    );
  }
});

test('nested and array disclosures are rebuilt, and __proto__ stays an ordinary claim', async () => {
  const city = disclose('s1', 'city', 'Lucknow');
  const address = disclose('s2', 'address', { _sd: [await digest(city)] });
  const nationality = disclose('s3', 'IN');
  const proto = disclose('s4', '__proto__', { polluted: true });
  const result = await verify(await present({
    payload: {
      _sd: [await digest(address), await digest(proto)],
      nationalities: [{ '...': await digest(nationality) }, { '...': await digest('decoy') }],
    },
    disclosures: [address, city, nationality, proto],
  }));
  assert.equal(result.claims.address.city, 'Lucknow');
  assert.deepEqual([...result.claims.nationalities], ['IN']);
  assert.equal(Object.getPrototypeOf(result.claims), Object.prototype);
  assert.equal(result.claims.polluted, undefined);
});

test('untrusted issuers and bad signatures are rejected', async () => {
  const attacker = await keyPair();
  await rejects(await present({ payload: { iss: 'https://evil.example' } }), 'untrusted_issuer');
  await rejects(await present({ payload: { iss: 'constructor' } }), 'untrusted_issuer');
  await rejects(await present({ signWith: attacker.privateKey }), 'bad_signature');
  // A key offered by the token itself is never used.
  await rejects(await present({ signWith: attacker.privateKey, header: { jwk: attacker.jwk } }), 'bad_signature');
  await rejects(await present(), 'untrusted_issuer', { trustedIssuers: {} });
});

test('algorithm, type and header substitutions are rejected', async () => {
  await rejects(await present({ header: { alg: 'none' } }), 'unsupported_alg');
  await rejects(await present({ header: { alg: 'HS256' } }), 'unsupported_alg');
  await rejects(await present({ header: { typ: 'JWT' } }), 'wrong_type');
  await rejects(await present({ header: { crit: ['x'] } }), 'unsupported_header');
  await rejects(await present({ payload: { _sd_alg: 'sha-512' } }), 'unsupported_alg');
  await rejects(await present(), 'wrong_type', { expectedVct: 'urn:example:other' });
});

test('expiry, not-before and unchecked status fail closed', async () => {
  await rejects(await present({ payload: { exp: T } }), 'expired');
  await rejects(await present({ payload: { exp: undefined } }), 'invalid_time');
  await rejects(await present({ payload: { exp: String(T + 60) } }), 'invalid_time');
  await rejects(await present({ payload: { nbf: T + 60 } }), 'not_yet_valid');
  const withStatus = await present({ payload: { status: { status_list: { idx: 1, uri: 'https://x.example' } } } });
  await rejects(withStatus, 'unchecked_status');
  assert.equal((await verify(withStatus, { allowUncheckedStatus: true })).issuer, ISS);
});

test('key binding must be present, fresh, signed by the holder and cover the disclosures', async () => {
  const attacker = await keyPair();
  await rejects(await present({ keyBinding: false }), 'key_binding');
  await rejects(await present({ kbSignWith: attacker.privateKey }), 'key_binding');
  await rejects(await present({ kbPayload: { aud: 'https://other.example' } }), 'key_binding');
  await rejects(await present({ kbPayload: { nonce: 'replayed' } }), 'key_binding');
  await rejects(await present({ kbPayload: { iat: T - 301 } }), 'key_binding');
  await rejects(await present({ kbPayload: { iat: T + 60 } }), 'key_binding');
  await rejects(await present({ kbHeader: { typ: 'JWT' } }), 'key_binding');
  await rejects(await present({ payload: { cnf: undefined } }), 'key_binding');
  await rejects(await present(), 'key_binding', { keyBinding: undefined });

  // Dropping a disclosure after the holder signed changes sd_hash.
  const parts = (await present()).split('~');
  parts.splice(1, 1);
  await rejects(parts.join('~'), 'key_binding');

  const unbound = await verify(await present({ keyBinding: false }), { requireKeyBinding: false });
  assert.equal(unbound.keyBound, false);
});

test('base64url is parsed strictly', async () => {
  const valid = await present({ keyBinding: false });
  const options = { requireKeyBinding: false };
  const [token, ...rest] = valid.split('~');
  await rejects([`${token}=`, ...rest].join('~'), 'malformed', options);
  await rejects([token, `${rest[0]}+`, ''].join('~'), 'malformed', options);
  await rejects(token, 'malformed', options);
  await rejects('a.b~', 'malformed', options);
  await rejects('x'.repeat(70000), 'too_large', options);
});

test('only values from the credential are marked verified, and they reach evaluate', async () => {
  const verification = await verify(await present());
  const applied = applyVerifiedClaims(
    verification,
    { annual_family_income: 1, state: 'UP' },
    { annual_family_income: 'annual_family_income', city: ['address', 'city'] },
    { now: NOW },
  );
  assert.deepEqual(applied.inputs, { annual_family_income: 250000, state: 'UP' });
  assert.deepEqual(applied.provenances, { annual_family_income: 'issuer_verified' });
  assert.deepEqual(applied.missing, ['city']);
  assert.equal(applied.assurance, 'self_declared');

  const only = applyVerifiedClaims(verification, {}, { dob: 'dob' }, { now: NOW });
  assert.equal(only.assurance, 'verified');

  const calls = [];
  const client = new KenriLocalClient({
    evaluator: (...args) => {
      calls.push(args);
      return '{}';
    },
  });
  await client.evaluate({ id: 's' }, only.inputs, '2026-12-31', { provenances: only.provenances });
  assert.deepEqual(JSON.parse(calls[0][1]), { dob: '2007-01-01' });
  assert.deepEqual(JSON.parse(calls[0][3]), { provenances: { dob: 'issuer_verified' } });
});

test('forged or expired results and non-scalar claims cannot be applied', async () => {
  const verification = await verify(await present());
  const code = (expected) => (err) => err.code === expected;
  assert.throws(() => applyVerifiedClaims({ ...verification }, {}, { dob: 'dob' }, { now: NOW }), code('unverified'));
  assert.throws(
    () => applyVerifiedClaims(verification, {}, { dob: 'dob' }, { now: NOW + 3_600_000 }),
    code('expired'),
  );
  assert.throws(() => applyVerifiedClaims(verification, {}, { key: 'cnf' }, { now: NOW }), code('unsupported_claim'));
});

test('the clock skew accepted at verification also applies when claims are used', async () => {
  const verification = await verify(await present({ payload: { exp: T - 30 } }), { clockSkewSeconds: 60 });
  assert.equal(verification.expiresAt, T - 30);
  assert.equal(applyVerifiedClaims(verification, {}, { dob: 'dob' }, { now: NOW }).assurance, 'verified');
  assert.throws(
    () => applyVerifiedClaims(verification, {}, { dob: 'dob' }, { now: NOW + 30_000 }),
    (err) => err.code === 'expired',
  );
});
