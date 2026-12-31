// SD-JWT VC verification with WebCrypto only (RFC 9901 and the IETF SD-JWT VC draft).
// Everything runs locally: issuer keys are supplied by the caller and nothing is fetched.
// Every check fails closed by throwing SdJwtError.
import { base64ToBytes, bytesToBase64Url } from './encoding.mjs';
import { computeDecisionAssurance } from './claims.mjs';

const MAX_LENGTH = 64 * 1024;
const MAX_DISCLOSURES = 256;
const MAX_DEPTH = 32;
const ES256_SIGNATURE_BYTES = 64;
const CREDENTIAL_TYPES = new Set(['dc+sd-jwt', 'vc+sd-jwt']);
// Registered claims the issuer must sign in the clear.
const NOT_DISCLOSABLE = new Set(['iss', 'nbf', 'exp', 'cnf', 'vct', 'vct#integrity', 'status']);

// Only results created by verifySdJwtVc are accepted by applyVerifiedClaims. The value
// is the accepted deadline, so a configured clock skew applies to both steps.
const verifiedResults = new WeakMap();

export class SdJwtError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'SdJwtError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new SdJwtError(code, message);
}

const subtle = () => globalThis.crypto.subtle;

const isObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);

function setOwn(target, key, value) {
  // Plain assignment would treat a "__proto__" claim as a prototype change.
  Object.defineProperty(target, key, { value, enumerable: true, writable: true, configurable: true });
}

function decodeBase64Url(text) {
  if (typeof text !== 'string' || !/^[A-Za-z0-9_-]+$/.test(text) || text.length % 4 === 1) {
    fail('malformed', 'Value is not unpadded base64url');
  }
  const bytes = base64ToBytes(text);
  // Rejects non-zero trailing bits, so each byte string has exactly one spelling.
  if (bytesToBase64Url(bytes) !== text) fail('malformed', 'Value is not canonical base64url');
  return bytes;
}

function decodeJson(text) {
  const bytes = decodeBase64Url(text);
  try {
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch {
    return fail('malformed', 'Value is not UTF-8 JSON');
  }
}

async function sha256Base64Url(text) {
  return bytesToBase64Url(await subtle().digest('SHA-256', new TextEncoder().encode(text)));
}

// Comparison time depends on the length only, not on where the strings differ.
function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function importP256(jwk) {
  if (!isObject(jwk) || jwk.kty !== 'EC' || jwk.crv !== 'P-256' || jwk.d !== undefined) {
    fail('invalid_key', 'Key must be a public EC P-256 JWK');
  }
  try {
    return await subtle().importKey(
      'jwk',
      { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y },
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify'],
    );
  } catch {
    return fail('invalid_key', 'Key could not be imported');
  }
}

function parseJws(compact) {
  const parts = compact.split('.');
  if (parts.length !== 3) fail('malformed', 'JWT must have three parts');
  const header = decodeJson(parts[0]);
  const payload = decodeJson(parts[1]);
  const signature = decodeBase64Url(parts[2]);
  if (!isObject(header) || !isObject(payload)) fail('malformed', 'JWT header and payload must be objects');
  if (header.alg !== 'ES256') fail('unsupported_alg', 'Only ES256 is accepted');
  if (header.crit !== undefined) fail('unsupported_header', 'Critical header parameters are not supported');
  if (signature.length !== ES256_SIGNATURE_BYTES) fail('bad_signature', 'ES256 signature must be 64 bytes');
  return { header, payload, signature, signingInput: new TextEncoder().encode(`${parts[0]}.${parts[1]}`) };
}

async function signatureMatches(jwk, jws) {
  const key = await importP256(jwk);
  return subtle().verify({ name: 'ECDSA', hash: 'SHA-256' }, key, jws.signature, jws.signingInput);
}

async function verifyIssuer(jws, trustedIssuers) {
  const { iss } = jws.payload;
  if (typeof iss !== 'string' || !isObject(trustedIssuers) || !Object.hasOwn(trustedIssuers, iss)) {
    fail('untrusted_issuer', 'Issuer is not trusted');
  }
  // Only caller-supplied keys are used; jwk, jku and x5c headers are ignored.
  let keys = [trustedIssuers[iss]].flat();
  if (typeof jws.header.kid === 'string') {
    keys = keys.filter((key) => key?.kid === undefined || key.kid === jws.header.kid);
  }
  for (const key of keys) {
    if (await signatureMatches(key, jws)) return iss;
  }
  return fail('bad_signature', 'Issuer signature is not valid');
}

function numericDate(payload, name, required) {
  const value = payload[name];
  if (value === undefined && !required) return undefined;
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    fail('invalid_time', `${name} must be a number`);
  }
  return value;
}

async function readDisclosures(encoded) {
  if (encoded.length > MAX_DISCLOSURES) fail('too_large', 'Too many disclosures');
  const byDigest = new Map();
  for (const text of encoded) {
    const parsed = decodeJson(text);
    if (!Array.isArray(parsed) || (parsed.length !== 2 && parsed.length !== 3) || typeof parsed[0] !== 'string') {
      fail('bad_disclosure', 'Disclosure must be [salt, value] or [salt, name, value]');
    }
    const digest = await sha256Base64Url(text);
    if (byDigest.has(digest)) fail('bad_disclosure', 'Disclosure is repeated');
    byDigest.set(digest, parsed);
  }
  return byDigest;
}

// Rebuilds the claims the holder chose to reveal. A tampered disclosure has a
// different digest, is never referenced, and is rejected by the unused check.
function reveal(payload, disclosures) {
  const seen = new Set();
  const used = new Set();

  const take = (digest, size) => {
    if (typeof digest !== 'string') fail('bad_disclosure', 'Digest must be a string');
    if (seen.has(digest)) fail('bad_disclosure', 'Digest appears more than once');
    seen.add(digest);
    const disclosure = disclosures.get(digest);
    if (disclosure === undefined) return undefined; // Withheld claim or decoy digest.
    if (disclosure.length !== size) fail('bad_disclosure', 'Disclosure does not fit its position');
    used.add(digest);
    return disclosure;
  };

  const walk = (node, depth) => {
    if (depth > MAX_DEPTH) fail('too_large', 'Claims are nested too deeply');
    if (Array.isArray(node)) {
      const out = [];
      for (const item of node) {
        if (isObject(item) && Object.hasOwn(item, '...')) {
          if (Object.keys(item).length !== 1) fail('bad_disclosure', 'Malformed array digest');
          const disclosure = take(item['...'], 2);
          if (disclosure) out.push(walk(disclosure[1], depth + 1));
        } else {
          out.push(walk(item, depth + 1));
        }
      }
      return Object.freeze(out);
    }
    if (!isObject(node)) return node;

    const out = {};
    for (const [key, value] of Object.entries(node)) {
      if (key === '_sd') continue;
      if (key === '...' || (key === '_sd_alg' && depth > 0)) fail('bad_disclosure', `Claim ${key} is not allowed here`);
      if (key !== '_sd_alg') setOwn(out, key, walk(value, depth + 1));
    }
    if (node._sd !== undefined) {
      if (!Array.isArray(node._sd)) fail('bad_disclosure', '_sd must be an array');
      for (const digest of node._sd) {
        const disclosure = take(digest, 3);
        if (!disclosure) continue;
        const [, name, value] = disclosure;
        if (typeof name !== 'string' || name === '_sd' || name === '...' || name === '_sd_alg') {
          fail('bad_disclosure', 'Disclosed claim name is not allowed');
        }
        if (depth === 0 && NOT_DISCLOSABLE.has(name)) {
          fail('bad_disclosure', `Claim ${name} must not be selectively disclosable`);
        }
        // Checked against the signed object too, so a disclosure cannot overwrite a claim.
        if (Object.hasOwn(node, name) || Object.hasOwn(out, name)) {
          fail('bad_disclosure', `Claim ${name} already exists`);
        }
        setOwn(out, name, walk(value, depth + 1));
      }
    }
    return Object.freeze(out);
  };

  const claims = walk(payload, 0);
  if (used.size !== disclosures.size) fail('bad_disclosure', 'Disclosure is not referenced by the credential');
  return claims;
}

async function verifyKeyBinding(kbJwt, presented, holderKey, expected, now, skew) {
  if (!isObject(expected) || typeof expected.audience !== 'string' || !expected.audience
    || typeof expected.nonce !== 'string' || !expected.nonce) {
    fail('key_binding', 'An expected audience and nonce are required to check key binding');
  }
  const jws = parseJws(kbJwt);
  if (jws.header.typ !== 'kb+jwt') fail('key_binding', 'Key binding JWT has the wrong type');
  if (!(await signatureMatches(holderKey, jws))) fail('key_binding', 'Key binding signature is not valid');
  const { aud, nonce, sd_hash: sdHash } = jws.payload;
  if (aud !== expected.audience) fail('key_binding', 'Key binding audience does not match');
  if (typeof nonce !== 'string' || !constantTimeEqual(nonce, expected.nonce)) {
    fail('key_binding', 'Key binding nonce does not match');
  }
  if (typeof sdHash !== 'string' || !constantTimeEqual(sdHash, await sha256Base64Url(presented))) {
    fail('key_binding', 'Key binding does not cover this presentation');
  }
  const iat = numericDate(jws.payload, 'iat', true);
  const maxAge = expected.maxAgeSeconds ?? 300;
  if (!Number.isFinite(maxAge) || maxAge < 0) fail('key_binding', 'maxAgeSeconds must be a non-negative number');
  if (iat > now + skew || now - iat > maxAge + skew) fail('key_binding', 'Key binding JWT is not fresh');
  const exp = numericDate(jws.payload, 'exp', false);
  const nbf = numericDate(jws.payload, 'nbf', false);
  if (exp !== undefined && now >= exp + skew) fail('key_binding', 'Key binding JWT has expired');
  if (nbf !== undefined && now + skew < nbf) fail('key_binding', 'Key binding JWT is not yet valid');
}

/**
 * Verify an SD-JWT VC presentation: `<issuer-jwt>~<disclosure>~...~[<kb-jwt>]`.
 * See sdjwt.d.mts for the options. Throws SdJwtError on any failure.
 */
export async function verifySdJwtVc(presentation, options = {}) {
  const {
    trustedIssuers,
    expectedVct,
    keyBinding,
    requireKeyBinding = true,
    allowUncheckedStatus = false,
    clockSkewSeconds = 0,
    now: nowOption = Date.now(),
  } = options;

  if (typeof presentation !== 'string') fail('malformed', 'Presentation must be a string');
  if (presentation.length > MAX_LENGTH) fail('too_large', 'Presentation is too large');
  const now = Number(nowOption) / 1000;
  if (!Number.isFinite(now)) fail('invalid_time', 'now must be a date or epoch milliseconds');
  if (!Number.isFinite(clockSkewSeconds) || clockSkewSeconds < 0 || clockSkewSeconds > 300) {
    fail('invalid_time', 'clockSkewSeconds must be between 0 and 300');
  }

  const parts = presentation.split('~');
  if (parts.length < 2) fail('malformed', 'Not an SD-JWT presentation');
  const [issuerJwt] = parts;
  const kbJwt = parts[parts.length - 1];
  const encodedDisclosures = parts.slice(1, -1);

  const jws = parseJws(issuerJwt);
  if (!CREDENTIAL_TYPES.has(jws.header.typ)) fail('wrong_type', 'Token is not an SD-JWT VC');
  const issuer = await verifyIssuer(jws, trustedIssuers);
  const { payload } = jws;

  const exp = numericDate(payload, 'exp', true);
  const nbf = numericDate(payload, 'nbf', false);
  if (now >= exp + clockSkewSeconds) fail('expired', 'Credential has expired');
  if (nbf !== undefined && now + clockSkewSeconds < nbf) fail('not_yet_valid', 'Credential is not yet valid');

  if (typeof payload.vct !== 'string' || !payload.vct) fail('wrong_type', 'Credential has no vct');
  if (expectedVct !== undefined && ![expectedVct].flat().includes(payload.vct)) {
    fail('wrong_type', 'Credential type is not the expected one');
  }
  if (payload._sd_alg !== undefined && payload._sd_alg !== 'sha-256') {
    fail('unsupported_alg', 'Only sha-256 disclosure digests are accepted');
  }
  // Revocation needs a network lookup, which this verifier never makes.
  if (payload.status !== undefined && allowUncheckedStatus !== true) {
    fail('unchecked_status', 'Credential has a revocation status that cannot be checked locally');
  }

  const claims = reveal(payload, await readDisclosures(encodedDisclosures));

  let keyBound = false;
  if (kbJwt) {
    if (!isObject(payload.cnf?.jwk)) fail('key_binding', 'Credential has no holder key');
    const presented = presentation.slice(0, presentation.length - kbJwt.length);
    await verifyKeyBinding(kbJwt, presented, payload.cnf.jwk, keyBinding, now, clockSkewSeconds);
    keyBound = true;
  } else if (requireKeyBinding !== false) {
    fail('key_binding', 'Key binding is required');
  }

  const result = Object.freeze({
    issuer,
    vct: payload.vct,
    claims,
    expiresAt: exp,
    keyBound,
  });
  verifiedResults.set(result, exp + clockSkewSeconds);
  return result;
}

function claimAt(claims, path) {
  let node = claims;
  for (const segment of path) {
    // Enumerable own properties only, so an array's length is not a claim.
    if (node === null || typeof node !== 'object' || !Object.prototype.propertyIsEnumerable.call(node, segment)) {
      return undefined;
    }
    node = node[segment];
  }
  return node;
}

/**
 * Copy verified claims into engine inputs. Only values taken from the credential
 * are marked issuer_verified, so a typed value never inherits its assurance.
 * The result feeds KenriLocalClient.evaluate(rulepack, inputs, asOf, { provenances }).
 */
export function applyVerifiedClaims(verification, inputs, claimMap, options = {}) {
  if (!verifiedResults.has(verification)) {
    fail('unverified', 'Expected the result of verifySdJwtVc');
  }
  const now = Number(options.now ?? Date.now()) / 1000;
  if (!Number.isFinite(now) || now >= verifiedResults.get(verification)) fail('expired', 'Credential has expired');
  if (!isObject(inputs) || !isObject(claimMap)) fail('malformed', 'inputs and claimMap must be objects');

  const merged = {};
  for (const [id, value] of Object.entries(inputs)) setOwn(merged, id, value);
  const provenances = {};
  const missing = [];
  for (const [id, path] of Object.entries(claimMap)) {
    const value = claimAt(verification.claims, [path].flat());
    if (value === undefined) {
      missing.push(id);
      continue;
    }
    if (typeof value !== 'string' && typeof value !== 'boolean' && !Number.isFinite(value)) {
      fail('unsupported_claim', `Claim for input ${id} is not a string, number or boolean`);
    }
    setOwn(merged, id, value);
    setOwn(provenances, id, 'issuer_verified');
  }

  const provided = Object.keys(merged).filter((id) => merged[id] !== undefined && merged[id] !== null);
  const assurance = computeDecisionAssurance(
    provided.map((id) => (Object.hasOwn(provenances, id) ? provenances[id] : 'self_declared')),
  );
  return { inputs: merged, provenances, missing, assurance };
}
