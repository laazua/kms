# KMS User Guide (English)

> Applies to the current repository HEAD (Stage 6 complete). Verified locally: the full `KMS_TEST_STUB=1` test suite, plus end-to-end `SIGN` on SoftHSM (including `openssl dgst -verify`). Real vendor HSMs, production networks, and systemd/container supervision remain **environment-verification items** and are not accepted on this machine.

This guide has five parts: build dependencies, deployment/runtime configuration, usage examples, using the library without the front service, and network/security boundaries. Every `<...>` is a placeholder. Never put real PINs, passwords, or private keys into code, configuration, or shell history.

---

## 0. Read this first

### 0.1 What the project contains

| Component | Path | Purpose |
|---|---|---|
| Core library | `src/*.c`, `src/*.h` | PKCS#11 adapter, session pool, key lifecycle, signing/issuance/CRL, certificate registry, ACL, audit, ops APIs |
| Server example | `examples/kms_server_main.c` → `target/kms_server` | Minimal front service: mTLS + IP ACL + certificate ACL + framed JSON + session pool |
| Client example | `examples/mtls_client.c` → `target/mtls_client_demo` | One-shot mTLS request; the same file also provides failover/retry/config-loading C APIs |
| Tests/fixtures | `tests/`, `tests/fixtures/tls/` | Stub tests, mTLS test certificates, integration/regression/acceptance |
| Build entry | root `Makefile` | The only build/test entry point |

### 0.2 Two ways to use it

1. **Front service (default)**: clients connect to `kms_server` over mTLS and send length-prefixed JSON. The server performs authentication, authorization, key lookup, HSM signing/issuance, registry and CRL operations.
2. **Embedded library (no front service)**: your own C program links `src/*.c` and calls the session pool, key manager, signer, issuer, and CRL APIs directly. There is no network, mTLS, or ACL; your program must provide those boundaries. See Section 4.

### 0.3 A protocol fact you must know

The `kms_server` wire protocol is **not HTTP/1.1**. It is:

```
[4-byte big-endian length N][N bytes of UTF-8 JSON]
```

The outer transport is TLS 1.2+ with mutual authentication. Therefore:

- You cannot call `https://host:8443/...` with `curl`.
- Use `target/mtls_client_demo`, or implement the frame format yourself.
- Server responses use the same 4-byte big-endian length + JSON framing.

### 0.4 Capabilities and limitations (current code)

| Capability | Status | Notes |
|---|---|---|
| `SIGN` (op=1) | Implemented | RSA/ECDSA, SHA-1/256/384/512, default SHA-256 |
| `ISSUE` (op=2) | Implemented | Input is a base64 CSR (DER/PEM); output is base64 certificate DER; writes the registry |
| `CERT_QUERY` (op=3) | Implemented | Query by `serial` or `fingerprint_sha256` |
| `CERT_LIST` (op=4) | Implemented | `limit`/`offset` pagination |
| `CERT_REVOKE` (op=5) | Implemented | Only active certificates; reason code 0-6 |
| `CRL_PUBLISH` (op=6) | Implemented | Five-step transaction, HSM-signed CRL, atomic publish |
| `CRL_GET` (op=7) | Implemented | Returns base64 of the published CRL DER |
| mTLS / TLS 1.2+ | Implemented | Server requires a client certificate; client verifies server certificate and hostname |
| Certificate ACL / IP ACL | Implemented | CN + op bitmask + key_id; IPv4/CIDR |
| Audit log | Library implemented, **not wired in the example server** | `rest_server` supports `audit_log_path`, but `kms_server_main`/config never sets it |
| `cert.policy.file` enforcement | Library implemented, **not used by the example `ISSUE` path** | The key is required, but `ISSUE` builds a policy containing only `crl.uri` |
| CSR self-signature check | Parsed into `signature_valid`, **invalid signatures are not rejected by `ISSUE`** | Verify explicitly in an embedded flow before issuing |
| HTTP/REST | Not supported | See 0.3; it is a custom framed protocol |
| OCSP / KMIP / PKCS#11 network proxy | Not supported | Explicitly out of scope |
| Multi-threaded/multi-process server | Not in the example | `kms_server_main` handles connections synchronously; the session pool itself is thread-capable |
| Client demo config file | Not supported | `mtls_client_demo` only takes CLI arguments; `kms_mtls_client_config_load` is a library API |
| `pkcs11.lib` config key | Validated only; not used for loading | The actual PKCS#11 library is linked at **build time** via `PKCS11_LIB` |
| `network_zone` config key | Validated/recorded only | Does not drive runtime network policy |

---

## 1. Build dependencies

### 1.1 Dependency list

| Dependency | Purpose | Stub build | Production/SoftHSM build |
|---|---|---|---|
| C11 compiler (`gcc` or `clang`) | Compile | Required | Required |
| `make` | Build entry | Required | Required |
| `pthread` | Concurrency/thread-local storage | Required (system library) | Required |
| OpenSSL development package (`libssl`, `libcrypto`, headers) | TLS, X.509, digests, base64, verification | Required | Required |
| PKCS#11 headers (`pkcs11.h`) | Compile-time PKCS#11 API | Not needed (`tests/stub/`) | Required; `PKCS11_INC` points to the header directory |
| PKCS#11 shared library | Link/runtime | Not needed | Required; `PKCS11_LIB` points to the vendor or SoftHSM library |
| `pkg-config` | Check OpenSSL | Recommended | Recommended |
| SoftHSM2 (dev/test) | Real PKCS#11 path on a local machine | Not needed | Optional |
| `opensc` (provides `pkcs11-tool`) | Generate/inspect token objects during development | Not needed | Optional |
| `openssl` CLI | Generate test certificates, verify signatures, inspect CRLs | Needed for tests | Needed for operations |

### 1.2 Two build modes

| Mode | Command signature | Purpose | Boundary |
|---|---|---|---|
| stub | `KMS_TEST_STUB=1` | Local unit/integration/regression/acceptance; no real HSM | Proves interface contracts and error paths only; **not real-HSM acceptance** |
| Production/SoftHSM | `PKCS11_INC=... PKCS11_LIB=...` | Links a real PKCS#11 library | SoftHSM still does not equal hardware-HSM isolation or performance |

### 1.3 Installation examples

Rocky/Fedora:

```sh
sudo dnf install -y gcc make pkg-config openssl-devel softhsm p11-kit-devel opensc
```

Debian/Ubuntu:

```sh
sudo apt-get update
sudo apt-get install -y gcc make pkg-config libssl-dev softhsm2 libsofthsm2-dev opensc
```

> The `softhsm` package may ship the library without `pkcs11.h`. Locate the header package with `dnf provides '*/pkcs11.h'` or `apt-file search pkcs11.h`. Common providers: `p11-kit-devel`, `nss-util-devel`, `opencryptoki-devel`.

### 1.4 Build commands

```sh
# stub: tests/acceptance
make clean
make build KMS_TEST_STUB=1
make test KMS_TEST_STUB=1
make acceptance KMS_TEST_STUB=1

# Production/SoftHSM: server + client examples
make clean
make server client \
  PKCS11_INC=/usr/include/p11-kit-1/p11-kit \
  PKCS11_LIB=/usr/lib64/pkcs11/libsofthsm2.so
```

Artifacts:

- `target/kms_server`
- `target/mtls_client_demo`
- `target/*.o`
- Test binaries under `target/bin/`
- Acceptance report at `target/acceptance/acceptance-report.md`

> `make clean` deletes the whole `target/`, including `target/tls/` test certificates. Regenerate fixtures before rerunning tests or starting the server manually.

### 1.5 Locating headers and libraries

```sh
# Find pkcs11.h
rpm -ql p11-kit-devel | grep pkcs11.h        # Rocky/Fedora
dpkg -L libsofthsm2-dev | grep pkcs11.h      # Debian/Ubuntu

# Find the PKCS#11 library
ls -l /usr/lib64/pkcs11/libsofthsm2.so
ls -l /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so
```

`PKCS11_LIB` can be a library path or linker flags (for example `'-L/opt/vendor/lib -lvendorpkcs11'`).

### 1.6 Common build problems

| Symptom | Cause | Fix |
|---|---|---|
| `pkcs11.h: No such file or directory` | Production build without `PKCS11_INC` | Install the header package and set `PKCS11_INC`, or use `KMS_TEST_STUB=1` |
| `CKA_DISABLED` undeclared | Older PKCS#11 v2.x headers | `src/pkcs11_adapter.h` already provides a fallback; ensure you include the repository header |
| Unresolved PKCS#11 symbols | `PKCS11_LIB` missing or wrong | Point it at the vendor/SoftHSM library; set `LD_LIBRARY_PATH` at runtime if needed |
| `make test` skips C tests | `KMS_TEST_STUB=1` not set | Use `make test KMS_TEST_STUB=1` when no vendor library is available |

---

## 2. Deployment and runtime configuration

### 2.1 Suggested directories and permissions

```text
/etc/kms/
  kms-server.conf          0600 root:kms
  cert-policy.conf         0644 root:kms
  acl.conf                 0640 root:kms
  ip_acl.conf              0640 root:kms
  tls/
    ca.crt                 0644
    server.crt             0644
    server.key             0600 kms:kms
  pin                      0600 root:kms   # only for pin.source=file

/var/lib/kms/
  cert-registry.jsonl      0600 kms:kms
  cert-registry.jsonl.state.json  0600 kms:kms
  kms.crl.der              0644
  audit.log                0600 kms:kms
```

- The service user should only read configuration, TLS private keys, the PIN file, and the registry. It should not have HSM management privileges.
- Private keys, PIN files, the registry, and the state sidecar must never be committed.
- `data/` and a local `config/kms-server.conf` are already treated as local runtime artifacts by `.gitignore`.

### 2.2 Server configuration keys (complete)

Format: `key=value`, `#` starts a comment (inline comments are supported), unknown keys are rejected, and keys that imply PIN/password literals (for example `pin=`, `password=`, `secret=`) are rejected.

| Key | Required | Default | Meaning and runtime behavior |
|---|---|---|---|
| `pkcs11.lib` | Yes | None | Records the HSM library path; **validated non-empty only, not used for dlopen**. The actual library is linked at build time via `PKCS11_LIB` |
| `pkcs11.token_label` | Yes | None | Resolves the slot by token label at startup via `kms_pkcs11_resolve_slot_by_token_label` |
| `key.label` | Yes | None | HSM private-key label used by `SIGN`, `ISSUE`, and `CRL_PUBLISH` (also used as `ca_key_id`) |
| `cert.policy.file` | Yes | None | Certificate policy path; **the example `ISSUE` path does not load or enforce it**. Only embedded flows can call `kms_policy_load`/`kms_policy_validate` explicitly |
| `tls.ca` | Yes | None | CA bundle used to verify client certificates |
| `tls.crt` | Yes | None | Server certificate; clients verify hostname/SAN |
| `tls.key` | Yes | None | Server private key; mode 0600 |
| `tls.min_version` | Yes | None | Only `1.2` is accepted; the code hard-codes TLS 1.2 as the minimum and cannot downgrade |
| `listen_addr` | Yes | None | IPv4 listen address; the example supports IPv4 only |
| `port` | Yes | None | 1-65535 |
| `network_zone` | Yes | None | Network-zone label; **validated/recorded only, does not drive runtime policy** |
| `acl.file` | Yes | None | Client certificate CN → op/key_id authorization table |
| `ip_acl.file` | Yes | None | Source IPv4/CIDR allowlist |
| `pin.source` | Yes | None | `env` or `file`; the `kms_server` example **supports `env` only** |
| `pin.env` | Yes if `env` | None | PIN environment-variable name (not the PIN value) |
| `pin.file` | Yes if `file` | None | Controlled PIN file path (not the PIN value) |
| `cert_registry_path` | No | `data/cert-registry.jsonl` | Certificate registry JSONL; parent directory must exist |
| `crl_output_path` | No | `data/kms.crl.der` | Published CRL DER path |
| `crl_validity_seconds` | No | `86400` | 3600-2592000 |
| `cert_list_default_limit` | No | `50` | 1-100 |
| `cert_list_max_limit` | No | `100` | If present, must equal 100 |

Example (never put a real PIN here):

```ini
pkcs11.lib=/usr/lib64/pkcs11/libsofthsm2.so
pkcs11.token_label=kms-token
key.label=signing-key
cert.policy.file=/etc/kms/cert-policy.conf

listen_addr=127.0.0.1
port=8443
network_zone=dmz-kms

tls.ca=/etc/kms/tls/ca.crt
tls.crt=/etc/kms/tls/server.crt
tls.key=/etc/kms/tls/server.key
tls.min_version=1.2

acl.file=/etc/kms/acl.conf
ip_acl.file=/etc/kms/ip_acl.conf

pin.source=env
pin.env=KMS_PIN

cert_registry_path=/var/lib/kms/cert-registry.jsonl
crl_output_path=/var/lib/kms/kms.crl.der
crl_validity_seconds=86400
cert_list_default_limit=50
cert_list_max_limit=100
```

### 2.3 PIN injection

The example server explicitly checks:

```c
if (pin_cfg.source != KMS_PIN_SOURCE_ENV || pin_cfg.env_name == NULL || pin_cfg.env_name[0] == '\0')
{
    fprintf(stderr, "this example supports pin.source=env only\n");
    return 1;
}
```

So the currently supported way to run `target/kms_server` is:

```sh
export KMS_PIN='<UserPIN>'   # injected by a controlled channel/secret manager; never commit
./target/kms_server /etc/kms/kms-server.conf
```

At the library level, `pin.source=file` and an external agent callback are supported (`src/pin_provider.h`), but the example server does not wire them. To use file/agent PIN sources, call `kms_pin_acquire` in an embedded program or modify the example entry point.

### 2.4 mTLS certificate preparation

Server requirements:

- `tls.ca`: CA used to verify client certificates; the client certificate must chain to it.
- `tls.crt` / `tls.key`: server certificate and private key; clients verify the hostname with `SSL_set1_host`.
- `SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT`: the handshake fails if the client presents no certificate.
- Client `SSL_VERIFY_PEER` + hostname verification: the server certificate SAN must contain the hostname/IP used by the client.

Local test fixtures (test only):

```sh
# Generates target/tls/{ca,server,client,unauthorized}.{crt,key}
sh tests/fixtures/tls/gen_tls_fixtures.sh
```

Fixture details:

- CA: `CN=KMS Test CA`
- Server: `CN=localhost`, SAN `DNS:localhost, IP:127.0.0.1`
- Authorized client: `CN=client-ok`
- Unauthorized client: `CN=client-bad`

Production certificates must be issued by a controlled CA, and the client CN must match `acl.file`. Never use test private keys in any real environment.

### 2.5 Access-control files

**Certificate ACL** (`acl.file`):

```text
# allow <subject_cn> <ops> <key_id,...>
# ops is a decimal bitmask: bit 1<<(op-1)
#   op1 SIGN=1, op2 ISSUE=2, op3 QUERY=4, op4 LIST=8,
#   op5 REVOKE=16, op6 CRL_PUBLISH=32, op7 CRL_GET=64
allow client-ok 3 signing-key
allow admin-ok 124 signing-key
```

Rules:

- The CN must exactly match the client certificate Subject CN and be printable ASCII.
- `SIGN`/`ISSUE` must also match `key_id`, which must be one of the listed labels.
- `QUERY`/`LIST`/`REVOKE`/`CRL_*` check only CN + op when `key_id` is omitted. If a request does include `key_id`, it must match that entry's key list; omitting it is recommended.
- No match, malformed fields, or an empty table means deny; the maximum is 64 entries.
- Denied paths never call `C_Sign`.

**IP ACL** (`ip_acl.file`):

```text
allow 127.0.0.1
allow 10.0.0.0/8
allow 192.168.0.0/16
```

Only IPv4 dotted decimal or CIDR is supported. An empty table or an invalid source is denied. The server takes the source IP from the `accept()` peer address.

### 2.6 Certificate policy file

Format (`config/cert-policy.example`):

```ini
subject.allowed_cn=localhost
san.allowed_types=DNS,IP
san.allowed_dns_suffix=localhost
san.allowed_ip=127.0.0.1
ku.required=digitalSignature
ku.forbidden=keyEncipherment
bc.ca_allowed=false
bc.pathlen_max=0
```

Library API:

```c
KmsCertPolicy policy;
kms_policy_load("/etc/kms/cert-policy.conf", &policy, err, sizeof(err));
kms_policy_validate(&policy, &csr_view, err, sizeof(err));
```

**Important**: the `kms_server` `ISSUE` path currently does not load `cert.policy.file`. It builds a policy object containing only `crl.uri` from the request `template`. Therefore:

- Policy files do not automatically apply to front-service issuance.
- If you need policy enforcement, use the embedded flow in Section 4 and call `kms_policy_validate` before issuing.
- Alternatively, wire it into the `ISSUE` branch of `sign_request.c` (a code change, out of scope here).

### 2.7 Certificate registry and CRL

- `cert_registry_path`: append-only JSONL. Each record contains serial, subject/issuer CN, validity, SHA-256 fingerprint, certificate DER base64, status, revocation time/reason, key_id, and issue time.
- `cert_registry_path.state.json`: CRL state sidecar containing `crl_number`, `pending_crl_number`, `pending_crl_sha256`, `stale`, and the last thisUpdate/nextUpdate. Do not edit it manually.
- `crl_output_path`: CRL DER; published with tmp + fsync + rename, mode 0644.
- Revocation only updates the registry and marks the CRL stale. Generating/publishing the CRL requires an explicit `op=6`.
- A CRL larger than 16 MiB is refused; a warning starts at 12 MiB.

### 2.8 Client configuration

`config/mtls-client.conf.example` is the client-library configuration sample:

```ini
targets=127.0.0.1:8443,127.0.0.1:8444
tls.ca=/etc/kms/tls/ca.crt
tls.crt=/etc/kms/tls/client.crt
tls.key=/etc/kms/tls/client.key
timeout_ms=1000
max_retries=2
failover=1
```

| Key | Meaning |
|---|---|
| `targets` | Comma-separated `host:port` list, 1-8 entries; order is priority |
| `tls.ca` | CA used to verify the server certificate |
| `tls.crt` / `tls.key` | Client mTLS certificate and private key |
| `timeout_ms` | Per-attempt connect + handshake + read/write timeout, >0 |
| `max_retries` | Retries per target, >=0 |
| `failover` | 1=move to the next target after failure; 0=retry only the current target |

**Note**: the `main` in `target/mtls_client_demo` only parses CLI arguments and does not read this file. Use the C API for config loading and failover (see 3.10).

### 2.9 Startup sequence and validation

`kms_server` startup:

1. Load configuration; reject unknown keys and PIN-literal keys.
2. Validate required keys, port, `tls.min_version=1.2`, registry/CRL paths, limits, and PIN source.
3. Support `pin.source=env` only; read the `pin.env` name.
4. `kms_pool_init(pin_env, 8, 5000)`: initialize PKCS#11 and read the PIN.
5. Resolve the slot by `pkcs11.token_label`.
6. Map to `KmsServerConfig`; install SIGINT/SIGTERM handlers.
7. Create socket, bind, listen; enter the accept loop.
8. Handle each connection synchronously: TLS handshake → IP ACL → read frame → JSON parse → certificate ACL → open registry → (op6) CRL state recovery → dispatch → audit → response.

Important behavior:

- Configuration validation **does not open** referenced files. Bad TLS/ACL/registry paths may only surface on the first connection.
- The example server is single-threaded and handles one connection at a time. Do not treat it as a high-concurrency production gateway.
- Startup checks HSM initialization and the token label only; it does not pre-check that the key exists. `key.label` is resolved on `SIGN`.

### 2.10 Runtime limitations (must know)

- `kms_server_main` has no systemd/container/multi-process/thread-pool integration. Add production supervision yourself.
- Audit: `rest_server` supports `cfg->audit_log_path`, but `kms_server_config_to_rest` sets it to `NULL` and there is no config key for it. The example writes no audit log.
- `cert.policy.file` does not participate in the example `ISSUE`.
- `ISSUE` does not reject CSRs with invalid self-signatures; it only parses fields.
- `pkcs11.lib` is not used to load the library at runtime. Changing libraries requires a rebuild/relink.
- The client demo has no config-file/failover CLI; use the library API.
- There is no built-in rate limiting, WAF, OCSP, or online revocation checking. Network/adjacent systems must provide them.

---

## 3. Usage examples

### 3.1 Build the server and client

```sh
make clean
make server client \
  PKCS11_INC=/usr/include/p11-kit-1/p11-kit \
  PKCS11_LIB=/usr/lib64/pkcs11/libsofthsm2.so
```

### 3.2 Prepare SoftHSM (development)

```sh
mkdir -p ~/softhsm/tokens
cat > ~/softhsm2.conf <<'EOF'
directories.tokendir = /home/<user>/softhsm/tokens
objectstore.backend = file
log.level = ERROR
EOF
export SOFTHSM2_CONF=~/softhsm2.conf

softhsm2-util --init-token --free --label kms-token \
  --pin '<UserPIN>' --so-pin '<SOPIN>'
softhsm2-util --show-slots
```

Generate a signing key (dev/test only; production keys should be generated inside the HSM by your key-management process):

```sh
export KMS_PIN='<UserPIN>'
pkcs11-tool --module /usr/lib64/pkcs11/libsofthsm2.so \
  -l --pin "$KMS_PIN" \
  --keypairgen --key-type rsa:2048 \
  --label signing-key --id 01
```

Verify:

```sh
pkcs11-tool --module /usr/lib64/pkcs11/libsofthsm2.so \
  -l --pin "$KMS_PIN" --list-objects --type privkey
```

### 3.3 Generate test mTLS certificates

```sh
sh tests/fixtures/tls/gen_tls_fixtures.sh
ls -l target/tls/
```

Test only. Production certificates must come from a controlled CA.

### 3.4 Start the server

```sh
export SOFTHSM2_CONF=~/softhsm2.conf
export KMS_PIN='<UserPIN>'
./target/kms_server /etc/kms/kms-server.conf
```

Expected output:

```text
kms_server listening on 127.0.0.1:8443 (Ctrl+C to stop)
```

Stop with `Ctrl+C` or `SIGTERM`; the example closes the listener and cleans up the session pool.

### 3.5 Client CLI

```sh
./target/mtls_client_demo <host> <port> <ca> <cert> <key> '<request-json>' [req_len]
```

Example:

```sh
./target/mtls_client_demo 127.0.0.1 8443 \
  target/tls/ca.crt target/tls/client.crt target/tls/client.key \
  '{"op":1,"digest":"SHA256","data_b64":"aGVsbG8=","key_id":"signing-key","alg":"RSA"}'
```

Success:

```json
{"ok":1,"sig_b64":"..."}
```

`req_len` may be omitted. If the JSON contains NUL or you need an exact length, pass the eighth argument.

### 3.6 Request JSON fields

General rules:

- The request must be a JSON object. Unknown fields are rejected. Private-key-like fields (`private_key`, `key`, `pin`, `password`, `p`, `q`, etc.) are rejected.
- String fields are UTF-8; `data_b64` is standard base64.
- `op` is required.
- The request is limited to 1 MiB after `data_b64` decoding; signatures/certificate DER are limited to 8 KiB.

| Field | Type | Applies to | Meaning |
|---|---|---|---|
| `op` | int | All | 1=SIGN, 2=ISSUE, 3=CERT_QUERY, 4=CERT_LIST, 5=CERT_REVOKE, 6=CRL_PUBLISH, 7=CRL_GET |
| `digest` | string | 1 | Digest name: `SHA1`/`SHA256`/`SHA384`/`SHA512` (also `SHA-256` etc.); default `SHA256` |
| `data_b64` | string | 1,2 | op1: data to sign (the server hashes it); op2: base64 of a CSR (DER or PEM) |
| `key_id` | string | 1,2 | HSM private-key label; op1 is the signing key, op2 is the CA key (both default to `key.label`) |
| `alg` | string/int | 1,2 | `RSA`/`1` or `ECDSA`/`EC`/`2`; must match the actual key type |
| `template` | object/string/null | 2 | Issuance parameters: `issuer_cn`, `crl_uri`, `serial`, `validity_days`, `pathlen` |
| `serial` | string | 3,5 | Certificate serial, hex, 1-64 chars, no `0x` prefix |
| `fingerprint_sha256` | string | 3 | Certificate SHA-256 fingerprint, hex, exactly 64 chars |
| `limit` | int | 4 | Page size, default 50, 1-100 |
| `offset` | int | 4 | Offset, default 0, >=0 |
| `reason` | int | 5 | Revocation reason 0-6 |

`template` keys:

| Key | Default | Meaning |
|---|---|---|
| `issuer_cn` | `KMS Sub CA` | Certificate Issuer CN |
| `crl_uri` | `http://127.0.0.1/crl.pem` | CRL Distribution Point URI |
| `serial` | `1` | Positive serial number; provide a unique value explicitly |
| `validity_days` | `365` | Validity in days, >0 |
| `pathlen` | `-1` | Sub-CA pathLenConstraint; -1 means unset; terminal certificates normally leave it unset |

> For `ISSUE`, `key_id` is the CA private-key label and `alg` is the CA key algorithm. For `SIGN`, `key_id` is the signing-key label and `alg` is the signing-key algorithm.

### 3.7 Request/response examples per op

#### op=1 SIGN

Request:

```json
{
  "op": 1,
  "digest": "SHA256",
  "data_b64": "aGVsbG8=",
  "key_id": "signing-key",
  "alg": "RSA"
}
```

Response:

```json
{"ok":1,"sig_b64":"VQEl74A+..."}
```

Meaning: the server hashes `hello` with SHA-256, wraps it in a PKCS#1 v1.5 DigestInfo for RSA, and signs with the HSM private key. For ECDSA it sends the digest to `CKM_ECDSA`.

#### op=2 ISSUE

Prepare a CSR:

```sh
openssl req -new -newkey rsa:2048 -nodes \
  -keyout /tmp/leaf.key -out /tmp/leaf.csr \
  -subj "/CN=leaf.example.com"
B64=$(base64 -w0 /tmp/leaf.csr)
```

Request:

```json
{
  "op": 2,
  "data_b64": "<base64 of CSR>",
  "key_id": "signing-key",
  "alg": "RSA",
  "template": {
    "issuer_cn": "KMS Sub CA",
    "serial": 1001,
    "validity_days": 365,
    "crl_uri": "http://crl.example.com/kms.crl"
  }
}
```

Response:

```json
{"ok":1,"cert_der_b64":"MIIC..."}
```

Meaning: issue a terminal certificate (CA:FALSE) with the CA private key in the HSM and write it to the registry. If the registry write fails, no success response is returned.

#### op=3 CERT_QUERY

By serial:

```json
{"op":3,"serial":"03e9"}
```

Or by fingerprint:

```json
{"op":3,"fingerprint_sha256":"<64 hex chars>"}
```

Response:

```json
{"ok":1,"op":3,"item":{"serial":"03e9","subject_cn":"leaf.example.com","issuer_cn":"KMS Sub CA","not_before":"...","not_after":"...","fingerprint_sha256":"...","cert_der_b64":"...","status":"active","revoked_at":"","revoke_reason":-1,"key_id":"signing-key","issued_at":"..."}}
```

Provide exactly one of `serial` and `fingerprint_sha256`.

#### op=4 CERT_LIST

```json
{"op":4,"limit":20,"offset":0}
```

Response:

```json
{"ok":1,"op":4,"total_count":1,"offset":0,"limit":20,"items":[{"serial":"03e9","subject_cn":"...","status":"active",...}]}
```

#### op=5 CERT_REVOKE

```json
{"op":5,"serial":"03e9","reason":1}
```

Response:

```json
{"ok":1,"op":5,"serial":"03e9","status":"revoked","revoked_at":"2026-12-02T08:00:00Z","revoke_reason":1}
```

Reason codes: 0 unspecified, 1 keyCompromise, 2 cACompromise, 3 affiliationChanged, 4 superseded, 5 cessationOfOperation, 6 certificateHold. Only active certificates can be revoked; a repeat returns `cert_already_revoked`. Success only marks the CRL stale; it does not publish automatically.

#### op=6 CRL_PUBLISH

```json
{"op":6}
```

Response:

```json
{"ok":1,"op":6,"crl_number":7,"this_update":"...","next_update":"...","stale":false}
```

#### op=7 CRL_GET

```json
{"op":7}
```

Response:

```json
{"ok":1,"crl_der_b64":"MIIB..."}
```

### 3.8 Responses and errors

Success always includes `"ok":1`. Failure:

```json
{"ok":0,"err":"denied"}
```

| `err` | Meaning |
|---|---|
| `invalid` | Invalid parameter/state |
| `parse` | JSON/frame/CSR parse failure |
| `range` | Too long/out of range |
| `denied` | Certificate ACL/IP ACL/private-key-like field |
| `sign` | Signing/issuance/response construction failed |
| `pkcs11` | HSM session/key/signing failure; server stderr has `pool_rc`/`krc`/`sign_rc` |
| `not_found` | Certificate/CRL not found |
| `registry_write` / `registry_full` / `registry_corrupt` | Registry write/capacity/corruption |
| `cert_already_revoked` / `cert_not_active` | Revocation state not allowed |
| `crl_publish_failed` / `crl_state_write` / `crl_too_large` | CRL publish/state write/over 16 MiB |

Troubleshooting:

- `err=pkcs11` and `krc=-4`: no private key matching `key.label` in the HSM.
- `err=pkcs11` and `pool_rc=-1`: wrong PIN, token cannot log in, or wrong slot.
- `err=denied`: check the certificate CN in `acl.file`, then the ops bitmask and `key_id`, then the source IP in `ip_acl.file`.
- `err=registry_corrupt`: the registry failed to open or parse, including a missing path, missing parent directory, or insufficient permissions.
- `read response failed`: older versions closed the connection on deny; current versions send an error frame. If it persists, check TLS certificates/hostname/port.

### 3.9 Verify a signature

```sh
# Get the public key (development only)
pkcs11-tool --module /usr/lib64/pkcs11/libsofthsm2.so \
  -l --pin "$KMS_PIN" \
  --read-object --type pubkey --label signing-key --id 01 \
  --output-file /tmp/signing-key.der

openssl pkey -pubin -inform DER -in /tmp/signing-key.der -out /tmp/signing-key.pem

# Save sig_b64 from the response and decode it
printf '%s' '<sig_b64>' | base64 -d > /tmp/sig.bin
printf 'hello' > /tmp/data.bin
openssl dgst -sha256 -verify /tmp/signing-key.pem -signature /tmp/sig.bin /tmp/data.bin
# Expected: Verified OK
```

### 3.10 Client failover (C API)

`mtls_client_demo` does not read a config file. The following uses the library API from the same file:

```c
#include "mtls_client.h"

#include <stdio.h>
#include <string.h>

int main(void)
{
    KmsMtlsClientSettings cfg;
    char err[256];
    if (kms_mtls_client_config_load("/etc/kms/mtls-client.conf", &cfg, err, sizeof(err)) != 0)
    {
        fprintf(stderr, "config: %s\n", err);
        return 1;
    }

    const char* req = "{\"op\":1,\"digest\":\"SHA256\",\"data_b64\":\"aGVsbG8=\",\"key_id\":\"signing-key\",\"alg\":\"RSA\"}";
    char resp[65536];
    size_t resp_len = 0u;
    size_t attempts = 0u;
    int rc = kms_mtls_client_call_failover(cfg.targets, cfg.target_count, cfg.tls_ca_file, cfg.tls_cert_file,
                                           cfg.tls_key_file, &cfg.policy, req, strlen(req), resp, sizeof(resp),
                                           &resp_len, &attempts, err, sizeof(err));
    if (rc != 0)
    {
        fprintf(stderr, "call failed after %zu attempts: %s\n", attempts, err);
        return 1;
    }
    fwrite(resp, 1u, resp_len, stdout);
    return 0;
}
```

Link `examples/mtls_client.c` together with your program (it is not part of `target/*.o`; the file uses `KMS_CLIENT_MAIN` to separate the demo `main`):

```sh
cc -std=c11 -Wall -Wextra -pthread \
  -I/usr/include/p11-kit-1/p11-kit -Isrc -Iexamples \
  client_failover.c examples/mtls_client.c target/*.o \
  -lssl -lcrypto /usr/lib64/pkcs11/libsofthsm2.so \
  -o client_failover
```

> Field names follow `examples/mtls_client.h`. Check the header before compiling if you use a different version.

### 3.11 Operations APIs

`src/ops_endpoints.h` provides C APIs:

- `kms_ops_health`: `ready`, `hsm_session_ok`, `hsm_pool_initialized`, `hsm_pool_exhausted`, `status`.
- `kms_ops_hsm_session_status`: pool state and `last_pool_rc`.
- `kms_ops_key_list`: key metadata + public keys, no private keys.
- `kms_ops_audit_log`: read redacted audit content.
- `kms_ops_registry_status`: registry count/warning, CRL number/pending/stale/timestamps/readability.

These are **not** exposed over the `kms_server` wire protocol. If you expose them remotely, add mTLS + ACL + IP allowlisting and keep the same redaction rules.

---

## 4. Using the library without the front service (embedded)

### 4.1 When to use it

- Your application already runs in a controlled process and does not need to hop over the network to a KMS service.
- You need a custom request format, batch issuance, special policy, or a custom audit sink.
- You want to embed signing/issuance into an existing CA/gateway/CLI.

Cost: you must implement or consciously omit mTLS, ACL, IP allowlisting, rate limiting, audit, and process supervision. **Do not expose embedded capabilities directly to a network without equivalent boundaries.**

### 4.2 Linking

Build the object files first:

```sh
make clean
make build PKCS11_INC=/usr/include/p11-kit-1/p11-kit \
  PKCS11_LIB=/usr/lib64/pkcs11/libsofthsm2.so
```

Link your program:

```sh
cc -std=c11 -Wall -Wextra -pthread \
  -I/usr/include/p11-kit-1/p11-kit -Isrc \
  my_tool.c target/*.o \
  -lssl -lcrypto /usr/lib64/pkcs11/libsofthsm2.so \
  -o my_tool
```

Stub builds need `target/stub_pkcs11.o`, but `make build` does not produce it. Run `make target/stub_pkcs11.o KMS_TEST_STUB=1` first (or `make client KMS_TEST_STUB=1`, which builds it as a side effect), then link `target/*.o` (the glob includes it) and drop the PKCS#11 library:

```sh
make target/stub_pkcs11.o KMS_TEST_STUB=1
cc -std=c11 -Wall -Wextra -pthread -DKMS_TEST_STUB \
  -I/usr/include/p11-kit-1/p11-kit -Isrc -Itests/stub \
  my_tool.c target/*.o \
  -lssl -lcrypto -o my_tool
```

### 4.3 Direct signing (complete example)

This example bypasses `kms_server` and uses the session pool + key lookup + `kms_p11_signer_sign` directly:

```c
#include "key_manager.h"
#include "openssl_p11_signer.h"
#include "pkcs11_adapter.h"
#include "session_pool.h"

#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    /* 1. Initialize PKCS#11 and read the PIN (environment only) */
    if (kms_pool_init("KMS_PIN", 1u, 5000L) != 0)
    {
        fprintf(stderr, "pool init failed\n");
        return 1;
    }

    /* 2. Resolve the slot by token label (must be after initialization) */
    if (kms_pkcs11_resolve_slot_by_token_label("kms-token") != 0)
    {
        fprintf(stderr, "token not found\n");
        kms_pool_finalize();
        return 1;
    }

    /* 3. Acquire this thread's session (open + login) */
    CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
    if (kms_pool_acquire(&session) != 0)
    {
        fprintf(stderr, "acquire failed\n");
        kms_pool_finalize();
        return 1;
    }

    /* 4. Look up the private-key handle by label (metadata only, no export) */
    KmsKeyMeta meta;
    memset(&meta, 0, sizeof(meta));
    if (kms_key_find_by_label(session, "signing-key", &meta) != KMS_KEY_OK)
    {
        fprintf(stderr, "key not found\n");
        kms_pool_release(session);
        kms_pool_cleanup_thread();
        kms_pool_finalize();
        return 1;
    }

    /* 5. Sign: RSA uses SHA-256 + PKCS#1 v1.5 DigestInfo; ECDSA uses the raw digest */
    const unsigned char msg[] = "hello";
    unsigned char sig[512];
    size_t sig_len = 0u;
    int rc = kms_p11_signer_sign(session, meta.private_handle, msg, sizeof(msg) - 1u,
                                 KMS_KEY_ALG_RSA, NID_sha256,
                                 sig, sizeof(sig), &sig_len);
    if (rc != KMS_SIGNER_OK)
    {
        fprintf(stderr, "sign failed rc=%d\n", rc);
    }
    else
    {
        unsigned char b64[1024];
        int n = EVP_EncodeBlock(b64, sig, (int)sig_len);
        printf("{\"sig_b64\":\"%.*s\"}\n", n, b64);
    }

    /* 6. Clean up: metadata, session, thread session, library */
    kms_key_meta_free(&meta);
    kms_pool_release(session);
    kms_pool_cleanup_thread();
    kms_pool_finalize();
    return rc == KMS_SIGNER_OK ? 0 : 1;
}
```

Build and run:

```sh
cc -std=c11 -Wall -Wextra -pthread \
  -I/usr/include/p11-kit-1/p11-kit -Isrc \
  direct_sign.c target/*.o \
  -lssl -lcrypto /usr/lib64/pkcs11/libsofthsm2.so \
  -o direct_sign

export SOFTHSM2_CONF=~/softhsm2.conf
export KMS_PIN='<UserPIN>'
./direct_sign
```

Key points:

- `kms_pool_init` must run before `kms_pkcs11_resolve_slot_by_token_label`.
- One session pool per process. In a multi-threaded program, each thread calls `acquire`/`release`, and calls `kms_pool_cleanup_thread` before exiting.
- `kms_crypto_sign` is the lower-level `C_Sign` wrapper: for RSA you must supply a PKCS#1 v1.5 DigestInfo; for ECDSA you must supply the digest. Prefer `kms_p11_signer_sign` in normal use.
- Private keys appear only as `CK_OBJECT_HANDLE`. Do not attempt to read `CKA_VALUE`/`CKA_PRIVATE_EXPONENT`.

### 4.4 Certificate issuance

The recommended path reuses the high-level dispatch without the network. It already handles CSR parsing, registry writes, and certificate DER export:

```c
#include "cert_registry.h"
#include "session_pool.h"
#include "sign_request.h"

/* Pool/session initialization omitted; see 4.3 */

KmsCertRegistry* registry = NULL;
char err[512];
if (kms_cert_registry_open("/var/lib/kms/cert-registry.jsonl", &registry, NULL, err, sizeof(err)) != KMS_CERT_REG_OK)
{
    /* handle error */
}

KmsSignRequest req;
memset(&req, 0, sizeof(req));
req.op = KMS_SIGN_OP_ISSUE;
req.data = csr_der_or_pem;          /* public material: CSR */
req.data_len = csr_len;
snprintf(req.key_id, sizeof(req.key_id), "%s", "signing-key"); /* CA private-key label */
req.key_algorithm = KMS_KEY_ALG_RSA;
req.template_json = "{\"issuer_cn\":\"KMS Sub CA\",\"serial\":1001,\"validity_days\":365}";

KmsSignDispatchCtx ctx;
memset(&ctx, 0, sizeof(ctx));
ctx.session = session;
ctx.registry = registry;
ctx.cert_registry_path = "/var/lib/kms/cert-registry.jsonl";

KmsSignResponse resp;
memset(&resp, 0, sizeof(resp));
int rc = kms_sign_request_handle_ctx(&ctx, &req, &resp, err, sizeof(err));
if (rc == KMS_SIGN_REQ_OK)
{
    /* resp.cert_der / resp.cert_der_len is the certificate DER */
}

kms_sign_response_free(&resp);
kms_cert_registry_close(registry);
```

If you need **policy enforcement**, do it explicitly before dispatch:

```c
KmsCsrView view;
KmsCertPolicy policy;
if (kms_csr_parse(csr_der_or_pem, csr_len, KMS_CSR_FORMAT_PEM, &view, err, sizeof(err)) != KMS_CSR_OK) { /* ... */ }
if (kms_policy_load("/etc/kms/cert-policy.conf", &policy, err, sizeof(err)) != KMS_POLICY_OK) { /* ... */ }
if (kms_policy_validate(&policy, &view, err, sizeof(err)) != KMS_POLICY_OK) { /* reject issuance */ }
```

Also note: the current `ISSUE` path in `kms_sign_request_handle_ctx` does not reject a CSR with `view.signature_valid == 0`. Before production issuance, verify the CSR self-signature yourself (OpenSSL `X509_REQ_verify`) or use the `kms_csr_parse` result and reject explicitly.

If you need fully custom certificate fields, use the lower-level API:

```c
X509* cert = NULL;
KmsIssueParams params = {
    .csr = &view,
    .policy = &policy,
    .subject_pubkey = subject_pubkey, /* public key from the CSR, EVP_PKEY* */
    .issuer_cn = "KMS Sub CA",
    .serial = 1001,
    .validity_days = 365,
    .pathlen = -1,
    .key_algorithm = KMS_KEY_ALG_RSA,
};
kms_cert_issue_terminal(session, ca_private_handle, &params, &cert);
kms_cert_export_der(cert, der, sizeof(der), &der_len);
X509_free(cert);
```

### 4.5 CRL publishing

Reuse the high-level dispatch:

```c
KmsSignRequest req;
memset(&req, 0, sizeof(req));
req.op = KMS_SIGN_OP_CRL_PUBLISH;

KmsSignDispatchCtx ctx;
memset(&ctx, 0, sizeof(ctx));
ctx.session = session;
ctx.registry = registry;
ctx.cert_registry_path = "/var/lib/kms/cert-registry.jsonl";
ctx.crl_output_path = "/var/lib/kms/kms.crl.der";
ctx.crl_validity_seconds = 86400;
ctx.ca_key_id = "signing-key";
ctx.issuer_cn = "KMS Sub CA";

KmsSignResponse resp;
memset(&resp, 0, sizeof(resp));
int rc = kms_sign_request_handle_ctx(&ctx, &req, &resp, err, sizeof(err));
/* resp.json_body is {"ok":1,"op":6,...} */
kms_sign_response_free(&resp);
```

Or call `kms_crl_publish` directly:

```c
uint64_t crl_number = 0u;
kms_crl_publish(registry, "/var/lib/kms/cert-registry.jsonl",
                "/var/lib/kms/kms.crl.der", 86400,
                session, ca_private_handle, KMS_KEY_ALG_RSA,
                "KMS Sub CA", &crl_number, err, sizeof(err));
```

Publish semantics: pending → sign → SHA-256 → tmp+fsync+rename → finalized. A failure does not overwrite an existing valid CRL. If step 5 fails, the CRL is published but the state is not finalized; follow the recovery rules.

### 4.6 Using dispatch directly (minimum "no network service")

If you only want to remove TLS/ACL/IP allowlisting but keep the same request semantics as `kms_server`:

1. Parse JSON yourself (or construct `KmsSignRequest` directly).
2. Call `kms_sign_request_handle_ctx`.
3. Serialize `resp.sig` / `resp.cert_der` / `resp.json_body` yourself.

You reuse all SIGN/ISSUE/QUERY/LIST/REVOKE/CRL business logic, but you get **no** authentication, authorization, audit, or rate limiting. The caller must be trusted code inside your process.

### 4.7 Security responsibilities you take on

| Responsibility | Front service | Embedded |
|---|---|---|
| Transport encryption/peer authentication | mTLS | Your process boundary; add TLS/mTLS yourself across networks |
| Caller identity | Client certificate CN | Your application identity/permission model |
| Operation/key authorization | `acl.file` | Implement it yourself; at minimum op + key_id least privilege |
| Source IP restriction | `ip_acl.file` | Implement it yourself or rely on network policy |
| Audit | `rest_server` (not wired in the example) | Call `kms_audit_log_open/write` yourself |
| Rate limiting/replay protection | Not built in | Implement it yourself |
| Supervision/concurrency | Single-threaded example | Implement your own thread pool/process model |
| PIN injection | Environment (example) | Environment/controlled file/agent; never hard-code |

### 4.8 Development tools

```sh
# List token objects
pkcs11-tool --module /usr/lib64/pkcs11/libsofthsm2.so \
  -l --pin "$KMS_PIN" --list-objects

# Generate an RSA key pair (dev/test only)
pkcs11-tool --module /usr/lib64/pkcs11/libsofthsm2.so \
  -l --pin "$KMS_PIN" --keypairgen --key-type rsa:2048 \
  --label signing-key --id 01

# Read the public key and verify
pkcs11-tool --module /usr/lib64/pkcs11/libsofthsm2.so \
  -l --pin "$KMS_PIN" --read-object --type pubkey \
  --label signing-key --id 01 --output-file /tmp/pub.der
openssl pkey -pubin -inform DER -in /tmp/pub.der -out /tmp/pub.pem
```

Production keys should be generated inside the HSM by your key-management process with `CKA_SENSITIVE=true` and `CKA_EXTRACTABLE=false`. Do not import production private keys with `pkcs11-tool`.

---

## 5. Network deployment and security boundaries

### 5.1 Network zones

```text
┌────────────────────┐        mTLS/TLS1.2+        ┌──────────────────────────┐
│ Client / business   │ ─────────────────────────> │ KMS front-service zone   │
│ holds client cert   │  4B length + JSON          │ (DMZ) kms_server:8443    │
└────────────────────┘                            │ ACL + IP ACL + audit      │
                                                  └────────────┬─────────────┘
                                                               │ PKCS#11 (local/dedicated)
                                                               v
                                                  ┌──────────────────────────┐
                                                  │ HSM boundary              │
                                                  │ keys/sign/decrypt/RNG     │
                                                  └──────────────────────────┘

┌────────────────────┐
│ Offline root CA     │  issues/rotates sub-CAs in controlled windows
│ (physically isolated)│
└────────────────────┘
```

### 5.2 Ports and firewall

| Direction | Source | Destination | Port | Notes |
|---|---|---|---|---|
| Inbound | Business client subnet | KMS service | `port` (default 8443/tcp) | Allowlisted subnets only; mTLS required |
| Inbound | Operations/management subnet | KMS service | Same | Use separate ACL entries; never expose to the public Internet |
| Outbound | KMS service | HSM | Vendor-defined (local socket/dedicated network) | Never over the public Internet |
| Outbound | KMS service | Audit/monitoring | Site-specific | Only necessary channels |
| Outbound | KMS service | CRL distribution/object storage | Site-specific | Or let an external system pull `crl_output_path` |

The default `listen_addr=127.0.0.1` is for local use only. In production, bind an internal address in the dedicated zone and mirror the allowlist in firewalls/security groups.

### 5.3 Actual mTLS parameters

The code sets (`src/tls_transport.c`):

- Minimum protocol version: `TLS1_2_VERSION`; `tls.min_version` accepts only `1.2`.
- Server: `SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT`.
- Client: `SSL_VERIFY_PEER` + `SSL_set1_host(expect_host)`.
- Compression disabled: `SSL_OP_NO_COMPRESSION`.
- Renegotiation disabled: `SSL_OP_NO_RENEGOTIATION`.
- **No explicit cipher-suite allowlist** is set in code; OpenSSL defaults and security level apply. If compliance requires a fixed suite list, add it in code or the OpenSSL configuration and regress.

Deployment checks:

- The server certificate SAN must contain the hostname/IP the client actually uses.
- The client CA must verify the server certificate; the server CA must verify the client certificate.
- Check validity, chain, and revocation policy per organizational requirements. There is no OCSP.
- Never disable certificate verification or downgrade TLS.

### 5.4 Authorization order and denial semantics

`kms_rest_server_handle_conn` order:

1. TLS handshake (client certificate required).
2. IP ACL (`ip_acl.file`).
3. Read the 4-byte length + JSON (max 1 MiB).
4. JSON parse (reject unknown/private-key-like fields).
5. Certificate ACL (CN + op + key_id).
6. Open the certificate registry.
7. For op=6, perform CRL state recovery.
8. Business dispatch (only now can `C_Sign` happen).
9. Audit (if `audit_log_path` is configured).
10. Write the response.

Denial semantics:

- TLS failure: handshake fails; no application response.
- IP/certificate ACL denial: if TLS is established, return `{"ok":0,"err":"denied"}`; denied paths never call `C_Sign`.
- Parse failure: `{"ok":0,"err":"parse"}`.
- Business failure: the corresponding `err`.
- Older versions closed the connection on denial; current versions send an error frame.

### 5.5 HSM trust boundary

- Private keys are generated and used only inside the HSM. The application holds only `CK_OBJECT_HANDLE`, public keys, and certificates.
- `kms_key_generate` sets and reads back `CKA_SENSITIVE=true` and `CKA_EXTRACTABLE=false`.
- `kms_key_export_private_attempt` always returns denied. Any successful export is a severe incident.
- Every PKCS#11 call checks `CK_RV`; error paths call `C_CloseSession`/`C_DestroyObject`/`C_Finalize`.
- PINs come from environment/controlled file/agent; never hard-coded, never logged, and zeroized after use.
- Real-HSM CKA enforcement, session concurrency, PIN lockout, backup/restore, audit, and performance must be verified on site.

### 5.6 Audit and logging

- Audit field allowlist: `timestamp_ms/event_code/op/result_code/session/object_handle/key_id/event`, plus public certificate metadata (serial/fingerprint/subject_cn), CRL number/stage, and requester CN.
- Forbidden: private keys, PINs, plaintext to be signed, signature bit strings, CSR private keys, passwords.
- The library provides `kms_audit_log_open/write/read/close` and `kms_audit_line_is_clean`.
- **The example server currently writes no audit log** (`audit_log_path=NULL`, no config key). Production integration must set `cfg->audit_log_path` or write audit in an embedded flow.
- Recommendation: isolate/centralize audit storage, set retention and alerting, and scan for sensitive strings periodically.

### 5.7 File and process permissions

- Configuration, TLS private keys, PIN files, the registry, the state sidecar, and audit logs: least privilege, owned by the service user.
- `tls.key`, `pin`, `cert-registry.jsonl`, `.state.json`: 0600.
- `kms.crl.der`: 0644 (public material).
- Do not commit `target/`, `data/`, or a local `config/kms-server.conf`.
- Do not run the service as root. If binding a low port is required, use capabilities/port forwarding rather than long-running root.

### 5.8 Threat model and non-goals

Covered:

- Unauthorized clients: mTLS + certificate ACL + IP ACL.
- Over-privileged operations: op bitmask + key_id least privilege.
- Private-key leakage: keys never leave the HSM; requests/responses/audit contain no private keys.
- Eavesdropping/tampering: TLS 1.2+ mutual authentication.
- Resource leaks on error paths: CK_RV checks, object/session cleanup, test coverage.
- Registry/CRL corruption: append-only, state sidecar, atomic publish, recovery rules.

Non-goals/uncovered:

- OCSP, KMIP, PKCS#11 network proxy.
- Built-in rate limiting, WAF, DDoS protection, replay protection.
- Multi-tenancy isolation and HSM partition management.
- Real-HSM FIPS/certification, firmware vulnerabilities, supply-chain security.
- High availability/multi-active/automatic server failover (the client library has failover; the server example has no cluster).
- Automatic certificate-policy enforcement in `kms_server` (not wired).

### 5.9 Go-live checklist

- [ ] Rebuilt with production `PKCS11_INC`/`PKCS11_LIB`, not `KMS_TEST_STUB`.
- [ ] `kms_server` binds an internal address in a dedicated zone; the firewall allows only allowlisted subnets.
- [ ] Server/client certificates are issued by a controlled CA; SAN/CN are correct; private keys are 0600.
- [ ] `tls.min_version=1.2`; certificate verification is not disabled.
- [ ] `acl.file` follows least privilege; `ip_acl.file` contains only necessary subnets.
- [ ] PIN is injected through a controlled channel; no PIN literal in config/code/repository.
- [ ] The HSM contains the private key for `key.label`; CKA attributes have been read back.
- [ ] The `cert_registry_path` parent directory exists with controlled permissions; `crl_output_path` is writable.
- [ ] Audit is wired (the example server needs `audit_log_path` added).
- [ ] Smoke tests cover SIGN verification, ISSUE, QUERY/LIST, REVOKE, and CRL_PUBLISH/GET.
- [ ] Real-HSM/production-network verification is complete, with vendor/model/firmware/library versions recorded.

---

## Appendix A: Error quick reference

| `err` | Typical cause |
|---|---|
| `invalid` | Missing/invalid parameter, state not allowed, `limit` out of range |
| `parse` | JSON syntax, frame length, CSR parse failure |
| `range` | `data_b64` over 1 MiB, field too long |
| `denied` | ACL/IP ACL, private-key-like field |
| `sign` | Signing/issuance/response construction failed |
| `pkcs11` | Session/login/key lookup/`C_Sign` failed |
| `not_found` | Certificate/CRL not found |
| `registry_write` | Registry write failed |
| `registry_full` | Registry capacity full |
| `registry_corrupt` | Registry corrupted |
| `cert_already_revoked` | Already revoked |
| `cert_not_active` | Status is not active/revoked |
| `crl_publish_failed` | CRL publish failed |
| `crl_state_write` | CRL state finalization failed |
| `crl_too_large` | CRL > 16 MiB |

## Appendix B: Minimal request quick reference

```json
{"op":1,"digest":"SHA256","data_b64":"aGVsbG8=","key_id":"signing-key","alg":"RSA"}
{"op":2,"data_b64":"<CSR_B64>","key_id":"signing-key","alg":"RSA","template":{"serial":1001,"validity_days":365}}
{"op":3,"serial":"03e9"}
{"op":3,"fingerprint_sha256":"<64_HEX>"}
{"op":4,"limit":20,"offset":0}
{"op":5,"serial":"03e9","reason":1}
{"op":6}
{"op":7}
```

## Appendix C: Related documents

- Architecture and trust boundaries: `docs/design/architecture.md`
- Remote-interface selection: `docs/design/remote-interface.md`
- Front-service design: `docs/design/front-service.md`
- Build details: `docs/ops/build.md`
- Deployment and operations: `docs/ops/deployment.md`, `docs/ops/operations.md`
- SoftHSM quick start: `docs/ops/quickstart-server.md`
- Security audit checklist: `docs/security/audit-checklist.md`
- SoftHSM vs. real HSM: `docs/design/softhsm-vs-hsm.md`
