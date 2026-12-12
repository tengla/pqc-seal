/** A key in PEM, as bytes or text. */
export type PEM = Uint8Array | string;

export interface EncryptOptions {
  /**
   * The recipient's public key: an ML-KEM key, or an ML-KEM-768 key followed
   * by an X25519 key for hybrid mode.
   */
  key: PEM;
  /** Your ML-DSA private key, to sign with. */
  sign?: PEM | null;
}

export interface DecryptOptions {
  /** Your private key. */
  key: PEM;
  /** The sender's ML-DSA public key. If given, the file must be signed by it. */
  verify?: PEM | null;
}

export interface DecryptResult {
  plaintext: Buffer;
  /** Whether the file carried a signature. */
  signed: boolean;
  /** Whether the signature was checked, which is only when `verify` was given. */
  verified: boolean;
}

/** Encrypts data to a recipient. A string is encoded as UTF-8. */
export function encrypt(data: Uint8Array | string, options: EncryptOptions): Buffer;

/**
 * Decrypts a file made by `encrypt`. Throws if the file was made for another
 * key or was modified, or if `options.verify` is given and the file does not
 * carry a valid signature by that key.
 */
export function decrypt(data: Uint8Array, options: DecryptOptions): DecryptResult;
