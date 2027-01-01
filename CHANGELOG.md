# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.3.1] - 2027-01-01

### Fixed
- Fixes `AwsEncryptionSdk.Keyring.RawRsa` accepting an unwrapped data key of
  any length. A key whose length is not the one the algorithm suite requires
  is now a failed unwrap: the keyring tries the next encrypted data key, and
  a multi-keyring the next keyring. Before, a `:pkcs1_v1_5` keyring could
  return a wrong key and stop the right keyring from being tried, because
  OpenSSL 3.2 and later, and some patched older builds, answer a failed PKCS#1
  v1.5 unwrap with random bytes instead of an error. When nothing else unwraps
  the data key, the reason is the one any failed unwrap gives
  (`:unable_to_decrypt_data_key` from this keyring), where
  `AwsEncryptionSdk.Client` used to return
  `:invalid_plaintext_data_key_length`. Random bytes that happen to have the
  right length still pass, about 1 in 250 for a 2048-bit RSA key, so keep
  giving a new key a new key name.

### Security
- Refreshes this repository's `mix.lock`, which development and CI use, to
  clear 13 of the 17 dependency advisories Hex reported on 2026-12-31:
  hackney 4.9.1, ex_aws 2.8.1, ex_aws_kms 2.7.0, ssl_verify_fun 1.1.9,
  decimal 3.1.2 and yaml_elixir 2.13.1. Hex still reports CVE-2026-141131,
  CVE-2026-147783 and CVE-2026-150083 (hackney) and CVE-2026-117678 (idna),
  and the maintainers list more on GitHub for hackney, h2, quic and
  webtransport. The hackney releases that take those fixes need OTP 27, and
  this package supports OTP 26.
- The lock does not reach applications that use this package, and upgrading
  this package does not update their AWS client stack. Hosts using the KMS
  keyrings should update it themselves; the README's "With AWS KMS" section
  lists the versions for OTP 27 and OTP 26. Hosts on EC2 instance-role or
  ECS task-role credentials should use ex_aws 2.8.0 or later, with hackney
  4.x or Req, for CVE-2026-59697.

## [1.3.0] - 2026-12-31

### Added
- Adds a logged warning when `AwsEncryptionSdk.Keyring.RawRsa` wraps a data
  key with `:pkcs1_v1_5` padding or with an RSA key under 3072 bits. Use
  `{:oaep, :sha256}` or stronger and a key of 3072 bits or more, under a new
  key name, for new messages; the moduledoc covers the move. Each of the
  two warnings is logged once per running node. Wrapping still succeeds,
  every padding scheme stays supported, and decrypting neither warns nor
  changes. To silence the warnings, call
  `Logger.put_module_level(AwsEncryptionSdk.Keyring.RawRsa, :error)`.
  `{:oaep, :sha1}` logs nothing; the docs now steer new messages away from
  it.

## [1.2.2] - 2026-10-20

### Fixed
- Fixes `AwsEncryptionSdk.Stream.encrypt/3` ignoring its documented
  `:algorithm_suite` option: the stream now writes the suite the option
  names, checked against the client's commitment policy before the CMM is
  called, as `AwsEncryptionSdk.Client.encrypt/3` checks it. Before, the
  option was ignored and the stream wrote the policy's default suite
  (0x0578, or 0x0378 under `:forbid_encrypt_allow_decrypt`). A suite the
  policy forbids raises the RuntimeError the stream raises for any
  initialization error, naming the reason `Client.encrypt/3` returns
  (`:commitment_policy_requires_committed_suite` or
  `:commitment_policy_forbids_committed_suite`). Without the option
  nothing changes.
- Fixes `AwsEncryptionSdk.Stream.decrypt/3` and
  `AwsEncryptionSdk.Stream.Decryptor` refusing non-framed messages
  (content type 0x01, which other SDKs may write) on every suite: the
  stream now reads one to the plaintext the one-shot decrypt returns.
  Before, the decryptor read the body as a frame and refused it, typically
  with `{:error, {:sequence_mismatch, 1, n}}`, `n` read from the IV's
  first four bytes, and the stream raised its RuntimeError naming that
  reason.
  The body's one authentication tag covers the whole body, so the
  plaintext is emitted whole, as one `:verified` tuple, only after the
  tag (and, on a signed suite, the footer's signature) verifies; the
  decryptor buffers the body up to the content length it declares, and
  refuses a declared length above the format's limit (2^36 - 32 bytes)
  with `{:error, :content_too_large}`. Framed messages are read as
  before.
- Fixes `AwsEncryptionSdk.Crypto.ECDSA.verify/4` raising on a public key
  that is not a point on the curve: it now answers `false`, as the
  one-shot and streaming decrypts already do. Before, `:crypto` raised an
  ErlangError.
- Fixes encrypting a signed suite with a caller-assembled signing key on
  the other curve: `AwsEncryptionSdk.Encrypt.encrypt/3` (and
  `AwsEncryptionSdk.encrypt/3` and `encrypt_with_materials/3` with
  materials) and `AwsEncryptionSdk.Stream.Encryptor.init/2` now raise an
  `ArgumentError` naming the suite, the curve it signs on and the key's
  size, before anything is encrypted. Before, a P-384 key on 0x0214
  raised an ErlangError from `:crypto` once the body was encrypted, and a
  P-256 key on 0x0346, 0x0378 or 0x0578 signed without complaint, its
  32 bytes read as a P-384 scalar. The Default CMM generates the signing
  key on the suite's curve, so a client that encrypts through a CMM sees
  no change.
- Fixes `AwsEncryptionSdk.Cmm.Caching` serving an entry filled under a
  different materials-shaping configuration: the Caching CMM's cache key
  includes the materials-shaping configuration (the underlying CMM chain
  with each required-context CMM's keys, the request's commitment policy
  and, on encrypt, the required keys the request carries), so a
  differently configured CMM sharing the cache and partition id misses and
  refetches, and a hit always answers as a cold read would. Before, Caching
  CMMs over the default CMM and over the required-context CMM shared one
  entry, and a read reproducing every required key answered from the other
  side's entry: a message written before 1.1.0 failed
  `:header_authentication_failed` where a cold read decrypts, and a message
  written without required keys (every pair stored in the header)
  decrypted where a cold read refuses. That second read now refuses with
  `{:error, :header_authentication_failed}`, as a cold read through the
  required-context CMM does. On encrypt, two answers change the same way,
  and a hit now answers as a cold read would: a Caching CMM over the
  required-context CMM, after the default side filled the entry, was
  served that entry (no required keys) and wrote a message storing the
  required keys in its header; it now misses and writes them out of the
  header, as a cold read does. And a required-context CMM wrapping a
  Caching CMM that a bare client filled returned
  `{:error, {:required_keys_not_in_materials, keys}}`; it now succeeds, as
  a cold read does. Likewise, for a client under
  `:require_encrypt_require_decrypt` sharing a Caching CMM with a
  `:forbid_encrypt_allow_decrypt` client, an entry the permissive client
  filled no longer answers: a stream encrypt writes the committed default
  suite instead of the cached non-committed one, a one-shot encrypt
  succeeds instead of refusing that entry with
  `:commitment_policy_requires_committed_suite`, and a stream decrypt of a
  non-committed message raises the RuntimeError naming that reason, as a
  cold read does, instead of decrypting.
  Identically configured Caching CMMs share entries as before.

## [1.2.1] - 2026-10-12

### Fixed
- Fixes signing on suite 0x0214 (AES_128_GCM_IV12_TAG16_HKDF_SHA256_ECDSA_P256):
  a message written on it now carries a P-256 verification key and a
  SHA-256 signature, as the suite specifies, and decrypts. Before, the
  engine signed it with a P-384 key and SHA-384, and its own one-shot
  decrypt refused the message. The streaming decrypt now verifies on the
  suite's curve, so it reads correct 0x0214 messages from other SDKs
  (before, it raised on their P-256 key). For a verification key that is
  not a point on the suite's curve, `AwsEncryptionSdk.Stream.Decryptor`
  now returns `{:error, :signature_verification_failed}` instead of
  raising; through `AwsEncryptionSdk.Stream.decrypt/3` the refusal is the
  RuntimeError the stream raises for any decrypt error, naming
  `:signature_verification_failed`. A 0x0214 message written by 1.2.0 or
  earlier carries a P-384 key and no longer decrypts streaming either; the
  one-shot decrypt already refused it. Nothing written on suites 0x0346,
  0x0378 or 0x0578 changes: they still sign with P-384 and SHA-384.

## [1.2.0] - 2026-10-12

### Added
- Refuses an encrypt that would exceed the specification's limit of
  2^32 - 1 frames in one message with `{:error, :max_frames_exceeded}`,
  in the one-shot encrypt (before anything is encrypted) and in the
  streaming encryptor's `update/2` and `finalize/1`. Through
  `AwsEncryptionSdk.Stream.encrypt/3` the refusal is not a tuple: the
  stream raises the RuntimeError it raises for any error from `update/2`,
  "Encryption failed: :max_frames_exceeded". Before, nothing checked the
  count, and a frame numbered past the limit would have been written with
  its sequence number truncated to 32 bits. The limit is out
  of reach at the default frame length (about 16 TiB of plaintext); a
  1-byte frame length reaches it at 4 GiB.

### Deprecated
- Deprecates `AwsEncryptionSdk.Crypto.HeaderAuth.compute_header_auth_tag/2`
  and `/3` and `verify_header_auth_tag/2` and `/3`, which took the
  required pairs from the header's stored encryption context, where
  messages written by 1.1.0 and later no longer keep them. Use the
  `/4` arity, which takes the full encryption context and the required
  keys. The arities are kept, not removed; removal waits for a major
  release. Answers do not change. The decrypt result's
  `:encryption_context` is documented as the stored context: required
  pairs are the ones the caller reproduced.

### Fixed
- Refuses a decrypt through a Caching CMM over the required encryption
  context CMM that omits a required key with
  `{:missing_required_encryption_context_keys, keys}` when another Caching
  CMM over a different configuration (the default CMM) shares its cache
  and partition id. The decryption cache hit check now also requires the
  reading CMM's own required keys, read through nested Caching CMMs, so
  such a read goes to the underlying CMM instead of being served the other
  CMM's entry: before, it decrypted a message whose header stores the
  keys, and failed header authentication on a message written before
  1.1.0.

## [1.1.0] - 2026-10-07

### Changed
- CI and the release workflow fetch the test vectors
  (awslabs/aws-encryption-sdk-test-vectors) at one pinned commit,
  `b6a6c91e62cc67f891b5dc3d11b0f047d10baf76`, instead of a shallow clone
  of its default branch, and CI's test-vectors cache is keyed on that
  commit with no fallback key. Before, the cache key hashed `ci.yml`, so
  every workflow edit missed it, and its fallback could restore a clone
  the setup step then kept.

### Fixed
- Messages with required encryption context keys no longer store those
  keys in the header, as the specification requires; messages written by
  earlier versions still decrypt. The keys are still authenticated (the
  tail of the header-authentication AAD) and still bound into the encrypted
  data keys. A message another SDK writes with required keys left out of
  the header now decrypts: the default CMM appends the reproduced pairs
  absent from the header before the keyring unwraps and puts their keys in
  the required set. The read retries once under the stored context alone
  when that unwrap fails, or, on a keyring that does not bind the
  encryption context (raw RSA), when header authentication fails instead.
  The retry keeps a message readable when a caller passes a key the message
  never carried; when it fails too, the first failure is returned. A wrong
  value for a key the writer bound is still refused on every keyring. A
  message written before this version is read through
  `Cmm.RequiredEncryptionContext`, whose configured keys still join the
  decrypt-side required set.
- Signed suites write the signature verification key
  (`aws-crypto-public-key`) as the SEC 1 compressed point the specification
  requires, instead of the uncompressed point; both forms still read, so
  every signed message an earlier version wrote still verifies. Another SDK
  can now read a signed message this SDK writes.
- `Cmm.Caching` checks a decryption cache hit against the reproduced
  encryption context before serving it (#96): the hit is served only when
  the request agrees with everything the entry bound (the stored values
  agree, every key in the entry's required set is reproduced, and the
  reproduced pairs the header does not store are exactly the ones the entry
  bound). Otherwise the request goes the cache-miss way and
  the cold read decides, so a disagreeing reader is refused as on a cold
  read, and a failed read that populated the cache never makes a correct
  reader fail. The cache id is unchanged.
- Decrypt returns `{:error, :trailing_bytes}` for a message followed by
  trailing bytes, through `Client.decrypt/3`, `decrypt_with_keyring/3` and
  decrypt with materials, instead of a three-element `{:ok, message, rest}`
  tuple. The streaming decryptor already refused them.
- The header bytes change for every new message with required encryption
  context keys (the required pairs leave the stored context) and for every
  new message on a signed suite (the engine generates a P-384 verification
  key, which is now 68 base64 characters instead of 132).
- A 1.0.x reader cannot decrypt a message this version writes with required
  encryption context keys. Upgrade every reader before any writer; a
  rollback to 1.0.x strands those messages until the reader is upgraded
  again (nothing is lost: this version reads them).

## [1.0.1] - 2026-10-06

### Added
- A `hackney-1x` CI job on Elixir 1.18 / OTP 26: a fixture host on
  hackney 1.x (`test/fixtures/hackney1_host`, no committed lock) resolves
  the SDK and compiles a call into its ExAws KMS client, and the SDK's own
  suite runs on ex_aws 2.6 with hackney 1.x through the CI-only
  `HACKNEY_1X` switch in `mix.exs`.
- A release workflow (`.github/workflows/release.yml`): pushing a `v*.*.*`
  tag publishes to Hex only when the tagged commit is on the default
  branch, the tag names the `@version` in `mix.exs`, Hex does not already
  show that version, and the full quality gate is green there.

### Changed
- The optional KMS client stack now accepts hackney 1.x with ex_aws 2.6
  as well as hackney 4.x with ex_aws 2.7 (`{:hackney, "~> 1.21 or ~> 4.0"}`,
  `{:ex_aws, "~> 2.6"}`), and ex_aws_kms 2.5 (`{:ex_aws_kms, "~> 2.5"}`).
  A host already on hackney 1.x can resolve this package again; 1.0.0
  refused it. The README's "With AWS KMS" snippet shows the new ranges and
  the current `~> 1.0` requirement.

### Security
- The three hackney advisories 1.0.0 cites (GHSA-j9wq-vxxc-94wf,
  GHSA-mp55-p8c9-rfw2, GHSA-pj7v-xfvx-wmjq) are fixed only in hackney
  4.0.1 and later; a host on hackney 1.x keeps them. The SDK does not
  install hackney 1.x, it stops refusing hosts that already hold it, and
  its KMS requests use none of the affected options: no cookie options,
  no caller-built query strings, no proxy allowlist, no SOCKS5. hackney
  4.x stays the recommended pair.
- hackney 1.x also carries GHSA-gp9c-pm5m-5cxr (a SOCKS5 TLS upgrade that
  ignores the caller's timeout), reported by `mix deps.get` when a host
  resolves hackney 1.x. The SDK configures no SOCKS5 proxy, so its KMS
  requests do not reach it either.

## [1.0.0] - 2026-08-26

### Changed
- The AWS client stack (`ex_aws`, `ex_aws_kms`, `hackney`, `sweet_xml`) is
  now **optional**. Raw-keyring consumers get a lean dependency tree with no
  AWS, HTTP, or XML libraries; using the KMS keyrings now requires adding
  the four dependencies to your own `deps` (see the README's "With AWS KMS"
  section). The `AwsEncryptionSdk.Keyring.KmsClient.ExAws` module is
  compiled only when they are present. CI proves the raw-keyring path
  compiles and passes with none of them installed.

### Fixed
- README's Raw AES example used a keyword-argument form of `RawAes.new`
  that does not exist; it now shows the real positional
  `RawAes.new(namespace, name, key, algorithm)` arity, matching the
  moduledoc.
- Caching CMM `max_bytes` is now enforced: `AwsEncryptionSdk.Client.encrypt/3` passes the
  plaintext size to the CMM, and cache entries refresh before serving a
  request that would push cumulative bytes past the limit (previously the
  byte limit never tripped, and entries could overshoot it by one message).
  Deployments with a low `max_bytes` will see more key provider (KMS) calls -
  this is the intended security behavior, but may be a cost surprise.
- Streaming encrypt bypasses the Caching CMM cache unless the new
  `:plaintext_length` option is passed to `AwsEncryptionSdk.Stream.encrypt/3`, since the byte
  limit cannot be enforced without a declared length. Callers who know the
  total size can pass the option to keep caching.

### Removed
- `CacheEntry.exceeded_limits?/3`, replaced by `CacheEntry.can_serve?/4`,
  which checks the prospective total rather than already-recorded usage.

### Fixed
- AWS KMS integration tests are now excluded automatically when `KMS_KEY_ARN`
  is unset or when AWS rejects the configured credentials as unrecognized,
  instead of failing the suite with errors unrelated to this library.
  Signature and permission errors still fail, since those can indicate a real
  regression.
- Broken `examples/` links in the rendered Hex docs now point to the GitHub
  repository.

### Security
- Updated hackney to 4.x (with ex_aws 2.7 and ex_aws_kms 2.6) to resolve
  CR/LF injection and SSRF allowlist bypass advisories (GHSA-j9wq-vxxc-94wf,
  GHSA-mp55-p8c9-rfw2, GHSA-pj7v-xfvx-wmjq).
- Updated doctor to 0.23 to pull decimal 3.x, resolving the unbounded
  exponent DoS advisory (GHSA-rhv4-8758-jx7v).

## [0.7.0] - 2026-02-01

### Added
- Error test vector validation suite with 4,240 negative test cases (#77)
- Compressed EC public key decompression for P-256 and P-384 curves (#77)
- Multi-curve ECDSA signature verification supporting SHA-256/secp256r1 and SHA-384/secp384r1 (#77)
- API mismatch test validating unsigned-only streaming decryption mode (#77)
- Comprehensive error categorization (bit flip, truncation, API mismatch, other) (#77)
- Full test vector runner executing 2,861 success test vectors via complete decrypt flow (#76)
- Comprehensive test coverage for all 11 ESDK algorithm suites including committed suites (0x0478, 0x0578)
- Test vector filtering helpers (success/error tests, raw key tests, encryption algorithm filters)
- Automatic test vector execution in CI with caching for performance
- EDK-based key name extraction for accurate keyring configuration
- Non-AWS encryption examples for local key usage without AWS credentials (#74)
- Raw AES example demonstrating all key sizes (128/192/256-bit) with encryption context
- Raw RSA example with all 5 padding schemes and PEM key loading from environment variables
- Multi-keyring local example showing key redundancy and rotation patterns
- API Stability Policy guide documenting semantic versioning and breaking change policy (#72)
- Comprehensive module grouping in Hex docs for all keyrings, CMMs, caching, and streaming modules (#72)
- User guides for Getting Started, Choosing Components, and Security Best Practices (#73)
- Automated testing for guide code examples with extraction and validation (#73)
- Advanced feature examples demonstrating streaming, caching, and required encryption context (#75)
- Streaming file encryption example with 10MB test file and memory-efficient processing
- Caching CMM example showing 2x performance improvement for high-throughput scenarios
- Required Encryption Context example enforcing mandatory context keys for compliance

### Changed
- README updated for v1.0.0 preparation with pre-release messaging removed (#79)
- Feature list converted to clean presentation without checkmark indicators (#79)
- Test statistics updated to reflect current 852 passing tests (#79)
- Documentation section added with links to guides, examples, and API reference (#79)
- Test vectors now run by default when available, improving from 91.8% to 92.6% code coverage (#76)
- Header authentication now uses full encryption context with required key filtering for spec compliance (#76)
- Algorithm suite deprecation warnings removed for cleaner test output (#76)
- Consolidated CHANGELOG entries to improve readability and scannability (#81)
- Enhanced streaming module documentation with usage guidance, memory efficiency details, and verification handling (#72)
- Examples reorganized into complexity-based subdirectories (01_basics, 02_advanced, 03_aws_kms) (#75)
- Examples README updated with category-based navigation and quick start commands

### Fixed
- ECDSA signature verification now handles compressed EC public keys (0x02/0x03 prefix) (#77)
- Signature verification uses correct hash algorithm and curve based on algorithm suite (#77)
- Header body serialization to include version/type bytes in AAD computation per spec (#76)
- Required encryption context filtering in header authentication tag computation (#76)
- CMM test vector helpers to extract key names from EDK provider_info (#76)
- Dialyzer typespec for `compute_header_auth_tag/4` to allow nil for optional parameter (#76)
- RSA keyring PEM loading to correctly decode keys using `pem_entry_decode` instead of `der_decode` (#74)
- All KMS examples updated to use correct Client API format (map-based return values)
- Client module now supports Caching CMM in dispatch clauses for encryption and decryption (#75)

## [0.6.0] - 2026-01-31

### Added
- Streaming encryption and decryption APIs for memory-efficient processing of large data (#60)
- Caching CMM for reducing expensive key provider calls with TTL and usage limits (#61)
- Required Encryption Context CMM for enforcing critical AAD keys during encryption/decryption (#62)

### Changed
- Integration tests now run by default in CI (#68)
- Coverage threshold adjusted from 94% to 92%

### Fixed
- KMS integration tests skip gracefully when AWS credentials unavailable (#68)

### Removed
- Temporary coveralls-ignore markers (#68)

## [0.5.0] - 2026-01-28

### Added
- AWS KMS Keyring for encrypting/decrypting data keys with AWS KMS (#48)
- AWS KMS Discovery Keyring for decrypt-only operations without specifying key ARN (#49)
- AWS KMS MRK Keyrings for cross-region Multi-Region Key decryption and disaster recovery (#50, #51)
- Multi-keyring enhancements: KMS generator validation, convenience constructors for MRK scenarios (#52)
- KMS client abstraction layer with ExAws implementation and mock for testing (#46, #47)
- Comprehensive documentation for AWS KMS keyrings with examples and usage guide (#53)

### Changed
- Increased minimum code coverage requirement from 93% to 94%

## [0.4.0] - 2026-01-27

### Added
- CMM (Cryptographic Materials Manager) behaviour interface with commitment policy support (#36)
- Default CMM implementation with keyring orchestration and ECDSA signing (#37)
- Client module with encrypt/decrypt APIs and commitment policy enforcement (#38, #39)
- Support for all 17 algorithm suites including signing and non-signing variants
- EDK count limit enforcement (max_encrypted_data_keys configuration)

### Changed
- Main API now recommends Client-based encryption workflow
- Renamed encrypt/decrypt to encrypt_with_materials/decrypt_with_materials
- Increased minimum code coverage requirement from 92% to 93%

## [0.3.0] - 2026-01-26

### Added
- Multi-Keyring for composing multiple keyrings with generator and child key support (#28)
- Raw RSA Keyring with support for PKCS1 v1.5 and OAEP padding schemes (#27)

### Changed
- Increased minimum code coverage requirement from 90% to 92%

## [0.2.0] - 2026-01-25

### Added
- Keyring behaviour interface with on_encrypt/on_decrypt callbacks (#25)
- Raw AES Keyring with AES-128/192/256 support (#26)
- GitHub Actions CI workflow with Elixir 1.16-1.18 and OTP 26-27 test matrix (#15)
- `/release` skill for automated version releases (#30)

### Changed
- Minimum Elixir version requirement from 1.18 to 1.16
- Minimum OTP version requirement to 26

## [0.1.0] - 2026-01-12

### Added
- Initial project structure with Apache License 2.0 and contribution guidelines (#20)
- Algorithm suite definitions for all 11 ESDK suites with commitment and signing support (#7)
- HKDF key derivation implementation per RFC 5869 (#8)
- Message format serialization supporting header v1/v2, framed/non-framed body, and footer (#9)
- Basic encryption and decryption operations with AES-GCM and key commitment (#10)
- Test vector harness for AWS Encryption SDK compatibility testing (#13)

[Unreleased]: https://github.com/riddler/aws-encryption-sdk-elixir/compare/v1.3.1...HEAD
[1.3.1]: https://github.com/riddler/aws-encryption-sdk-elixir/compare/v1.3.0...v1.3.1
[1.3.0]: https://github.com/riddler/aws-encryption-sdk-elixir/compare/v1.2.2...v1.3.0
[1.2.2]: https://github.com/riddler/aws-encryption-sdk-elixir/compare/v1.2.1...v1.2.2
[1.2.1]: https://github.com/riddler/aws-encryption-sdk-elixir/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/riddler/aws-encryption-sdk-elixir/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/riddler/aws-encryption-sdk-elixir/compare/v1.0.1...v1.1.0
[1.0.1]: https://github.com/riddler/aws-encryption-sdk-elixir/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/riddler/aws-encryption-sdk-elixir/compare/v0.7.0...v1.0.0
[0.7.0]: https://github.com/riddler/aws-encryption-sdk-elixir/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/riddler/aws-encryption-sdk-elixir/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/riddler/aws-encryption-sdk-elixir/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/riddler/aws-encryption-sdk-elixir/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/riddler/aws-encryption-sdk-elixir/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/riddler/aws-encryption-sdk-elixir/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/riddler/aws-encryption-sdk-elixir/releases/tag/v0.1.0
