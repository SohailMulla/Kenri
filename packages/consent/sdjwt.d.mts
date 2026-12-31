export type SdJwtErrorCode =
  | 'malformed'
  | 'too_large'
  | 'unsupported_alg'
  | 'unsupported_header'
  | 'untrusted_issuer'
  | 'invalid_key'
  | 'bad_signature'
  | 'invalid_time'
  | 'expired'
  | 'not_yet_valid'
  | 'wrong_type'
  | 'unchecked_status'
  | 'bad_disclosure'
  | 'key_binding'
  | 'unverified'
  | 'unsupported_claim';

export declare class SdJwtError extends Error {
  constructor(code: SdJwtErrorCode, message: string);
  code: SdJwtErrorCode;
}

/** `kid` picks a key when the token names one; the DOM `JsonWebKey` type lacks it. */
export type TrustedJwk = JsonWebKey & { kid?: string };

export interface VerifySdJwtVcOptions {
  /** Public P-256 JWKs you trust, keyed by the exact `iss` value. */
  trustedIssuers: Record<string, TrustedJwk | TrustedJwk[]>;
  /** Accept only these credential types. */
  expectedVct?: string | string[];
  /** What the holder's key binding JWT must contain. Use a fresh nonce for each request. */
  keyBinding?: { audience: string; nonce: string; maxAgeSeconds?: number };
  /** Defaults to true. */
  requireKeyBinding?: boolean;
  /** Accept a credential with a `status` claim even though revocation is not checked. Defaults to false. */
  allowUncheckedStatus?: boolean;
  /** 0 to 300. Defaults to 0. */
  clockSkewSeconds?: number;
  /** Defaults to the current time. */
  now?: number | Date;
}

export interface VerifiedSdJwtVc {
  readonly issuer: string;
  readonly vct: string;
  readonly claims: Readonly<Record<string, unknown>>;
  /** Seconds since the epoch. */
  readonly expiresAt: number;
  readonly keyBound: boolean;
}

export interface VerifiedInputs {
  inputs: Record<string, unknown>;
  provenances: Record<string, string>;
  /** Mapped inputs whose claim was not disclosed. */
  missing: string[];
  assurance: 'self_declared' | 'partially_verified' | 'verified';
}

export declare function verifySdJwtVc(presentation: string, options: VerifySdJwtVcOptions): Promise<VerifiedSdJwtVc>;

export declare function applyVerifiedClaims(
  verification: VerifiedSdJwtVc,
  inputs: Record<string, unknown>,
  claimMap: Record<string, string | string[]>,
  options?: { now?: number | Date },
): VerifiedInputs;
