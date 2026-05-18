# crypt

<img src="https://img.shields.io/badge/Donna-crypt-FF6347?style=for-the-badge" alt="Donna crypt"/>
<a href="https://donna-lang.github.io/crypt/"> <img src="https://img.shields.io/badge/Docs-Read-2F81F7?style=for-the-badge" alt="Docs - Read"/></a> 
<img src="https://img.shields.io/github/actions/workflow/status/donna-lang/crypt/test.yml?branch=main&label=Test&style=for-the-badge" alt="Test status"/>

Cryptographic hashing for the [Donna](https://github.com/donna-lang/donna) programming language.

## Overview

`crypt` provides hash functions and password hashing with no external system dependencies — every algorithm is vendored in the `ffi/` directory.

Supported algorithms:

| Algorithm | Output | Use case |
|-----------|--------|----------|
| SHA-224   | 56 hex | Hash-based message authentication |
| SHA-256   | 64 hex | General-purpose hashing, HMAC, signatures |
| SHA-384   | 96 hex | Higher-security hashing |
| SHA-512   | 128 hex | Maximum-security hashing |
| SHA-1     | 40 hex | Legacy compatibility (avoid for new work) |
| MD5       | 32 hex | Legacy checksums (avoid for security) |
| Argon2i   | —     | Password hashing (PHC string format) |
| Salt      | —     | Random hex string generator |

## Installation

Add to your `donna.toml` as a dependency:

```toml
[dependencies]
crypt = { git = "https://github.com/donna-lang/crypt", version = ">=0.1.0 and <1.0.0" }
```

Then import the module:

```donna
import crypt
```

## Quick start

Hash a string with SHA-256:

```donna
import crypt

pub fn main() -> Nil:
  let hash = crypt.sha256("hello")
  echo hash
  // "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
```

Hash a password with Argon2i:

```donna
import crypt

pub fn main() -> Nil:
  let encoded = crypt.argon2_hash("hunter2")
  echo encoded
  // "$argon2i$v=19$m=4096,t=3,p=1$..."

  let ok = crypt.argon2_verify("hunter2", encoded)
  echo ok  // True
```

Generate a random salt:

```donna
import crypt

pub fn main() -> Nil:
  let s = crypt.salt(16)
  echo s  // "a1b2c3d4e5f6..."
```

Run tests:

```sh
donna test
```

## API

For API Reference visit the generated docs [here](https://donna-lang.github.io/crypt/)

## Functions

| Function | Description |
|----------|-------------|
| `sha224(s)` | SHA-224 hash, returns 56 hex chars |
| `sha256(s)` | SHA-256 hash, returns 64 hex chars |
| `sha384(s)` | SHA-384 hash, returns 96 hex chars |
| `sha512(s)` | SHA-512 hash, returns 128 hex chars |
| `sha1(s)` | SHA-1 hash, returns 40 hex chars |
| `md5(s)` | MD5 hash, returns 32 hex chars |
| `argon2_hash(password)` | Argon2i password hash, returns PHC-encoded string |
| `argon2_verify(password, encoded)` | Verify password against PHC-encoded hash |
| `salt(n)` | Generate `n` random bytes as hex string |

## Licence

MIT
