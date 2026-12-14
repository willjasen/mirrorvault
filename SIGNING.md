# Signing

This project signs temporary age artifacts with ML-DSA-65, the standardized
post-quantum signature algorithm specified by NIST FIPS 204. The signature
sidecar detects unexpected local modification between export, staging,
decryption, and import. It is defense in depth: it does not prove that data
originated from Vaultwarden, establish a remote chain of custody, or replace age
encryption.

## Device signing key

On the first signing operation, the Rust CLI creates an ML-DSA-65 keypair:

```text
keys/mldsa65-signing-private.der.age
keys/mldsa65-signing-public.der.age
```

The keys use PKCS#8 private-key and SubjectPublicKeyInfo public-key DER
encodings, and both files are age-encrypted under the persistent config
recipient, whose private identity is in macOS Keychain. Private key material is
decrypted and serialized only in memory, never handed to an external process or
written as a plaintext file. The private ciphertext is set to `0600`. The
keypair remains under the repository so it can be reused by later runs on the
same device. The entire `keys/` directory, along with `*.pem` and `*.sig`, is
ignored by git.

Missing, invalid, or mismatched key files stop the operation; a new keypair is
created only when both key files are absent during signing. Verification never
generates keys. Plaintext legacy signing keys are rejected.

This implementation uses the RustCrypto `ml-dsa` crate. Its documentation
currently warns that the implementation has not been independently audited:
[crate security notice](https://docs.rs/ml-dsa/0.1.3/ml_dsa/).

## Signatures created

For every temporary encrypted artifact, the application creates one fixed-size
ML-DSA-65 signature in the `.sig` sidecar:

```text
artifact.age
artifact.age.sig
```

The exporter signs the ciphertext generated in memory, not a reopened disk
file, so a disk substitution cannot be silently signed as the original export.
`artifact.age.sig` signs those exact encrypted bytes. Plaintext signatures
are deliberately not created because a public signature over secret material
would let someone test guesses without possessing the age identity.

Older versions used P-256 ECDSA signatures. Existing P-256 key files are not
used or automatically deleted by the ML-DSA implementation, and existing
P-256 `.sig` files are not compatible with it. Temporary artifacts should be
regenerated after upgrading.

Older versions also created `artifact.age.plaintext.sig`. Current runs neither
create nor require that file. Run-specific temporary directories are removed
at the end of processing, so legacy temporary signatures should not be retained.

## Verification order

Before temporary data is used, the application:

1. captures the ciphertext bytes and verifies `artifact.age.sig` against them
2. decrypts and authenticates that same captured ciphertext in memory with the current run's
   identity
3. parses the data, writes it into the encrypted KeePass database, or streams it
   to an external CLI through a named pipe

A failed signature verification stops the operation. Age's authenticated
encryption detects modification when the artifact is decrypted.

## Security boundary

The signing key is local to the repository and device. This layer is useful for
detecting corruption or modification by something that cannot use the private
key. It does not provide source attestation: a process or user with access to
the private signing key can create valid signatures for different data.

That boundary is intentional. Vaultwarden authentication and HTTPS establish
the remote connection, post-quantum age protects temporary confidentiality and
ciphertext integrity, and ML-DSA-65 signatures provide an additional local
consistency check.

See [ENCRYPTION.md](ENCRYPTION.md) for the age identity lifecycle and encrypted
temporary-data flow.
