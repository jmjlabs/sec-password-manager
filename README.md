# sec-password-manager

Zero-dependency authenticated local credential vault in Java 25 LTS combining RFC 2898 `PBKDF2-HMAC-SHA256` master-key derivation, RFC 8439 `ChaCha20` stream encryption, AAD-bound `Encrypt-then-HMAC-SHA256` integrity tags, rejection-sampled secret generation, and a TeaVM AOT browser playground.

## System Intention & Functional Specification

`sec-password-manager` stores credentials inside a tamper-evident binary `JMPM` envelope:

- **Authenticated `JMPM` Binary Format:** Prepends a 37-byte header (`JMPM` magic, version, 32-bit KDF iteration count, 16-byte random salt, 12-byte random nonce) bound as Associated Authenticated Data (`AAD`) into a 32-byte constant-time `HMAC-SHA256` authentication tag over the `ChaCha20` ciphertext.
- **Rejection-Sampled Secret Generation & Re-Salting:** Generates unbiased random secrets by rejecting byte draws above the largest multiple of the alphabet length (`limit = (256 / N) * N`), and draws a fresh 16-byte salt and 12-byte nonce on every `seal()` write.

## Architecture & Data Flow

```text
  Master Passphrase + 16B Random Salt
                   |
                   v (PBKDF2-HMAC-SHA256)
            256-Bit Vault Key
                   |
                   v (ChaCha20 Block-0 Subkey + Counter=1 Stream)
  [37B AAD Header] || [Ciphertext] || [32B Constant-Time HMAC Tag]
```

## Module Responsibilities

| Module / File | Responsibility |
| :--- | :--- |
| `CryptoCore.java` | Pure-Java SHA-256, HMAC-SHA256, PBKDF2-HMAC-SHA256, RFC 8439 ChaCha20, and constant-time AEAD seal/open. |
| `PasswordVault.java` | `JMPM` envelope serializer, AAD header binder, rejection-sampled secret generator, and sensitive buffer zeroizer. |
| `demo/DemoEngine.java` | Pure-Java vault lifecycle and tamper-detection harness shared by `--demo` and TeaVM. |
| `src/teavm/java/.../WebBridge.java` | TeaVM `@JSFunctor` bridge exporting `window.jmjDemoDispatch`. |
| `cli/Main.java` | `SecureRandom`-backed CLI supporting `init`, `put`, `get`, `list`, and `--demo`. |

## Design Decisions & Trade-offs

- **Binding the 37-Byte Header as `AAD`:** Authenticating `magic || version || iterations || salt || nonce` inside the MAC prevents downgrade tampering on the KDF iteration header field.
- **Modulo-Bias Elimination in Secret Generation:** Discarding random bytes `>= floor(256 / |alphabet|) * |alphabet|` prevents low-index characters from appearing slightly more frequently than high-index symbols.

## Time & Space Complexity

*Note: Complexity reflects $E$ stored credentials of total byte length $B$ and PBKDF2 round count $C$.*

| Operation | Time Complexity | Space Complexity |
| :--- | :--- | :--- |
| Vault `seal` / `open` | $O(C + B)$ | $O(B)$ |
| Point Credential `get` / `put` | $O(1)$ hash lookup | $O(1)$ |

## Edge Cases Handled

- **Nonce Reuse Prevention:** Draws a fresh 12-byte nonce and 16-byte salt on every `seal()` invocation so sequential edits under the same master passphrase produce distinct keystreams.
- **Constant-Time Tag Verification:** Compares all 32 MAC tag bytes via bitwise XOR accumulation (`diff |= a[i] ^ b[i]`) before decrypting any payload bytes.

## Usage & Verification Commands

```bash
make lint
make test
make build
make demo
make build-pages

# Initialize, store, and retrieve credentials locally
java -jar target/sec-password-manager.jar -f vault.jmpm -m "strong-master-passphrase" init
java -jar target/sec-password-manager.jar -f vault.jmpm -m "strong-master-passphrase" put github jinto
java -jar target/sec-password-manager.jar -f vault.jmpm -m "strong-master-passphrase" get github
```

## Key Engineering Learnings

- **ChaCha20 Block-0 One-Time Subkey Derivation:** Following RFC 8439's key-separation pattern—reserving block counter `0` exclusively to derive the one-time authentication key and starting payload encryption at counter `1`—prevents keystream reuse between encryption and MAC computation.
