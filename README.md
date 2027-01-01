[![Hex Version](http://img.shields.io/hexpm/v/aws_encryption_sdk.svg)](https://hex.pm/packages/aws_encryption_sdk)
[![Hex Docs](https://img.shields.io/badge/hex-docs-lightgreen.svg)](https://hexdocs.pm/aws_encryption_sdk/)
[![Total Download](https://img.shields.io/hexpm/dt/aws_encryption_sdk.svg)](https://hex.pm/packages/aws_encryption_sdk)
[![Last Updated](https://img.shields.io/github/last-commit/riddler/aws-encryption-sdk-elixir.svg)](https://github.com/riddler/aws-encryption-sdk-elixir/commits/master)
[![CI](https://github.com/riddler/aws-encryption-sdk-elixir/actions/workflows/ci.yml/badge.svg)](https://github.com/riddler/aws-encryption-sdk-elixir/actions/workflows/ci.yml)
[![Coverage](https://codecov.io/gh/riddler/aws-encryption-sdk-elixir/branch/main/graph/badge.svg)](https://codecov.io/gh/riddler/aws-encryption-sdk-elixir)

# AWS Encryption SDK for Elixir

An Elixir implementation of the [AWS Encryption SDK](https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/introduction.html), providing client-side encryption compatible with all other AWS Encryption SDK implementations (Python, Java, JavaScript, C, CLI).

## Current Status

**Version**: 1.3.1

### Features

- Algorithm suite definitions (all 17 ESDK suites)
- HKDF key derivation per [RFC 5869](https://tools.ietf.org/html/rfc5869)
- Message format serialization/deserialization (v1 and v2 headers)
- Basic encrypt/decrypt operations
- Framed and non-framed body formats
- Key commitment verification for committed algorithm suites
- Test vector harness for cross-SDK compatibility testing
- Keyring behaviour interface
- Raw AES keyring
- Raw RSA keyring (all 5 padding schemes)
- Multi-keyring composition
- Cryptographic Materials Manager (CMM) with Default implementation
- Client module with commitment policy enforcement
- ECDSA signing for signed algorithm suites (P-256 and P-384)
- Support for all 17 algorithm suites
- AWS KMS Keyring
- AWS KMS Discovery Keyring
- AWS KMS MRK Keyring
- AWS KMS MRK Discovery Keyring
- Streaming encryption/decryption
- Caching CMM
- Required Encryption Context CMM

### Test Coverage

- 852 tests passing
- 92.6% code coverage

## Installation

Add `aws_encryption_sdk` to your list of dependencies in `mix.exs`:

```elixir
def deps do
  [
    {:aws_encryption_sdk, "~> 1.1"}
  ]
end
```

That is the complete installation for raw-keyring usage (`RawAes`,
`RawRsa`, and `Multi` compositions of them): fully offline envelope
encryption in the ESDK message format, with no AWS account, credentials,
or HTTP stack involved.

### With AWS KMS

The AWS client stack is **optional**. To use the KMS keyrings
(`AwsKms`, `AwsKmsDiscovery`, `AwsKmsMrk`, `AwsKmsMrkDiscovery`), add
the four optional dependencies to your own list:

```elixir
def deps do
  [
    {:aws_encryption_sdk, "~> 1.1"},
    {:ex_aws, "~> 2.6"},
    {:ex_aws_kms, "~> 2.5"},
    {:hackney, "~> 1.21 or ~> 4.0"},
    {:sweet_xml, "~> 0.7"}
  ]
end
```

The range admits hosts already on hackney 1.x (with ex_aws 2.6), which
carries the advisories listed in the CHANGELOG under 1.0.1; the SDK's KMS
requests use none of the affected options. Of those advisories, only
GHSA-gp9c-pm5m-5cxr concerns SOCKS5; the SDK configures no SOCKS5 proxy.
Later advisories also have no fix on that pair: CVE-2026-115693 (hackney
1.24 and later, if you set `cacerts` or `cacertfile`), CVE-2026-117678
(idna) and four in ex_aws, three of them S3 only.

Without the four AWS packages the KMS-backed client module is simply not
compiled; everything else works unchanged.

Your application resolves the AWS packages itself; this repository's
`mix.lock` does not reach it. We recommend OTP 27 or later with at
least these versions, as of 2026-12-31: hackney 4.15.2, ex_aws 2.8.0,
ex_aws_kms 2.7.0 and ssl_verify_fun 1.1.8. The exceptions:

- **On OTP 26**, use these versions: hackney 4.9.1, ex_aws 2.8.1,
  ex_aws_kms 2.7.0 and ssl_verify_fun 1.1.8 or later. hackney 4.9.1
  documents OTP 27+, but it builds and passes this package's tests on
  OTP 26. Hex reports four advisories still open there: CVE-2026-141131,
  CVE-2026-147783 and CVE-2026-150083 in hackney, and CVE-2026-117678 in
  idna. The maintainers list more on GitHub, such as GHSA-vq25-wm63-vmvw
  in h2 and GHSA-5577-x5fw-pp55 in hackney (HTTPS to IP addresses). The
  OTP 27 versions above clear them all.
- **With EC2 instance-role or ECS task-role credentials**, use ex_aws 2.8.0
  or later. Earlier versions can follow a redirect when they request a
  metadata token (CVE-2026-59697). ex_aws 2.8 works with hackney 4.x, or
  with Req and no hackney if you set
  `config :ex_aws, http_client: ExAws.Request.Req`, but does not resolve
  beside hackney 1.x. There, ex_aws 2.6 follows that redirect only if you
  set `force_redirect` in `:hackney_opts`, or use Req as its HTTP client.

## Usage

### Basic Encryption with Raw Keyring

```elixir
alias AwsEncryptionSdk.Client
alias AwsEncryptionSdk.Cmm.Default
alias AwsEncryptionSdk.Keyring.RawAes

# Create a raw AES keyring
key = :crypto.strong_rand_bytes(32)
{:ok, keyring} = RawAes.new("my-app", "data-key-1", key, :aes_256_gcm)

# Create CMM and client
cmm = Default.new(keyring)
client = Client.new(cmm)

# Encrypt data
plaintext = "Hello, World!"
{:ok, ciphertext} = Client.encrypt(client, plaintext,
  encryption_context: %{"purpose" => "example"}
)

# Decrypt data
{:ok, {decrypted, context}} = Client.decrypt(client, ciphertext)
# decrypted == "Hello, World!"
```

## AWS KMS Integration

The SDK provides four KMS keyring types for different use cases:

| Scenario | Recommended Keyring |
|----------|---------------------|
| Single key, known at encrypt/decrypt | `AwsKms` |
| Unknown key at decrypt time | `AwsKmsDiscovery` |
| Cross-region disaster recovery | `AwsKmsMrk` |
| Cross-region discovery | `AwsKmsMrkDiscovery` |
| Multiple keys for redundancy | `Multi` with KMS generator |

### Basic KMS Encryption

```elixir
alias AwsEncryptionSdk.Client
alias AwsEncryptionSdk.Cmm.Default
alias AwsEncryptionSdk.Keyring.AwsKms
alias AwsEncryptionSdk.Keyring.KmsClient.ExAws

# Create KMS client
{:ok, kms_client} = ExAws.new(region: "us-west-2")

# Create keyring with your KMS key ARN
{:ok, keyring} = AwsKms.new(
  "arn:aws:kms:us-west-2:123456789012:key/12345678-1234-1234-1234-123456789012",
  kms_client
)

# Create CMM and client
cmm = Default.new(keyring)
client = Client.new(cmm)

# Encrypt data
{:ok, ciphertext} = Client.encrypt(client, "Hello, World!",
  encryption_context: %{"purpose" => "example"}
)

# Decrypt data
{:ok, {plaintext, _context}} = Client.decrypt(client, ciphertext)
```

### AWS Credentials

The SDK uses ExAws for AWS integration. Configure credentials via:

1. **Environment variables**: `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`
2. **Instance profile**: Automatic on EC2/ECS/Lambda
3. **Explicit configuration**:

```elixir
{:ok, client} = ExAws.new(
  region: "us-west-2",
  config: [
    access_key_id: "AKIAIOSFODNN7EXAMPLE",
    secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
  ]
)
```

See [examples/](https://github.com/riddler/aws-encryption-sdk-elixir/tree/main/examples) for complete working examples.

## Documentation

- [Getting Started Guide](guides/getting-started.md) - Quick introduction to encryption basics
- [Choosing Components](guides/choosing-components.md) - Guide to selecting keyrings and CMMs
- [Security Best Practices](guides/security-best-practices.md) - Production security guidelines
- [API Stability Policy](guides/STABILITY.md) - Versioning and compatibility guarantees
- [Examples](https://github.com/riddler/aws-encryption-sdk-elixir/tree/main/examples) - Working code examples for all features
- [API Reference](https://hexdocs.pm/aws_encryption_sdk) - Complete API documentation

## Requirements

- Elixir 1.16 or later
- Erlang/OTP 26 or later

## Related Projects

### Official AWS Encryption SDKs
- [Python](https://github.com/aws/aws-encryption-sdk-python)
- [Java](https://github.com/aws/aws-encryption-sdk-java)
- [JavaScript](https://github.com/aws/aws-encryption-sdk-javascript)
- [C](https://github.com/aws/aws-encryption-sdk-c)
- [CLI](https://github.com/aws/aws-encryption-sdk-cli)

### Specification
- [AWS Encryption SDK Specification](https://github.com/awslabs/aws-encryption-sdk-specification)
- [Test Vectors](https://github.com/awslabs/aws-encryption-sdk-test-vectors)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

## License

This project is licensed under the Apache License 2.0 - see the [LICENSE](LICENSE) file for details.
