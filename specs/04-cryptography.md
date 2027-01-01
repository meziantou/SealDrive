# 04 — Cryptography

## 1. Algorithm choice (suite `0x0001`)

| Function | Algorithm | Parameters |
|----------|-----------|------------|
| Content and metadata encryption | **AES-256-GCM** | 256-bit key, 96-bit nonce, 128-bit tag |
| Key derivation | **HKDF-SHA-256** (RFC 5869) | |
| Chunk identity (dedup) | **HMAC-SHA-256** | 256-bit key, full 32-byte output |
| Password hashing | **Argon2id v1.3** (RFC 9106) | default m = 128 MiB, t = 3, p = 1, 16-byte salt, 32-byte output |
| Key wrapping (key slots) | AES-256-GCM | random 96-bit nonce, one wrap per key |
| Chunk boundaries | FastCDC with a keyed gear table | [08](08-file-operations.md) §2 |
| Random | OS CSPRNG | |

### Why AES-256-GCM with per-object keys

In 2026, AES-256-GCM, ChaCha20-Poly1305/XChaCha20-Poly1305 and AES-256-GCM-SIV are all considered secure. AES-256-GCM was chosen because:

- It is hardware-accelerated on every target (AES-NI/VAES, ARMv8 Crypto Extensions), available in Web Crypto, CryptoKit and every audited Rust library, and FIPS-approved.
- Its known weakness is the 96-bit nonce: random nonces under one key become risky after about 2³² messages, and nonce reuse is catastrophic. Here this is removed by design: **every object gets its own key**, derived with HKDF from a 256-bit random salt. Within one object, nonces are deterministic counters that never repeat. No two devices ever need to coordinate nonces.
- 256-bit keys keep a 128-bit security margin against quantum search (Grover). The vault format uses no public-key cryptography, so nothing stored in a vault depends on a quantum-vulnerable algorithm. Public-key cryptography is still used around it (HTTPS, passkeys, Windows Hello, signed web releases): §9 lists each use and its post-quantum status.

This is the construction used by Google Tink's "AES-GCM-HKDF streaming AEAD".

**Key commitment.** GCM is not key-committing. That matters only when an attacker can choose or know keys (for example "invisible salamanders" on shared content). In v1 every key comes from the user's secret VMK, so the attacker never knows a key. A future suite MAY add a key-commitment field when sharing is introduced.

## 2. Key hierarchy

```
 Credential (password | recovery phrase | passkey PRF output)
        │ Argon2id / HKDF
        ▼
       KEK ──AES-256-GCM unwrap──►  Key bundle  { epoch 1: VMK₁, epoch 2: VMK₂ (write), … }
                                          │
                     per epoch e:  PRKₑ = HKDF-Extract(salt = "SealDrive/v1" ‖ vault_id, IKM = VMKₑ)
                                          │
              ┌───────────────────────────┼─────────────────────────────┐
              ▼                           ▼                             ▼
   K_objₑ = Expand(PRKₑ,          K_chunkₑ = Expand(PRKₑ,        K_cdcₑ = Expand(PRKₑ,
     "SealDrive/v1/object-root")   "SealDrive/v1/chunk-id")     "SealDrive/v1/cdc-gear", 2048)
              │                       (only for the dedup epoch)     (only for the dedup epoch)
              ▼
   Object key = HKDF(salt = object_salt, IKM = K_objₑ,
                     info = "SealDrive/v1/object" ‖ object_type ‖ object_id)
```

All `Expand` outputs are 32 bytes unless a length is given. Info strings are ASCII bytes, without a terminator.

### 2.1 Vault Master Keys and epochs

- A VMK is 32 random bytes. The first epoch is `1`. A rotation adds a random number from 1 to 65 536 to the newest one: two devices that rotate at the same time must not give the same number to different keys, or each would take the other's data for damaged data of its own.
- The **key bundle** holds every VMK still needed to read the vault, and marks one of them as the **write epoch**.
- Every encrypted object records the epoch it was written with (envelope header). Readers pick the matching VMK.
- Rotation adds an epoch, rewrites all key slots, and migration re-encrypts every object. Old epochs are dropped from the bundle once no object uses them ([09](09-maintenance.md) §6).

### 2.2 Dedup keys

Chunk IDs and chunk boundaries must stay stable across content-key rotations; otherwise each rotation would rewrite every chunk list and break dedup between old and new data. So `K_chunk` and `K_cdc` are derived from the **dedup epoch**, recorded in the key bundle (`dedup_epoch`, [05](05-vault-format.md) §4). In layout 1 it is always `1` and never changes, because a full rekey creates a new vault ([09](09-maintenance.md) §6.3). The VMK of epoch 1 therefore stays in the bundle, flagged `dedup_only` once no object is encrypted with it.

- A **standard rotation** changes the write epoch only.
- A **full rekey** also changes the dedup keys: every file is re-chunked and re-hashed. It is done by cloning into a new vault. Use it when the VMK may have leaked, because a leaked `K_chunk` lets an attacker confirm guesses about known files.

## 3. Object encryption (envelope)

Every pack, log segment and checkpoint uses the same envelope (byte layout in [05](05-vault-format.md) §3).

- `object_id`: 16 random bytes, also the object's name.
- `object_salt`: 32 random bytes, stored in the plaintext header.
- **Object key:** `K = HKDF-SHA-256(salt = object_salt, IKM = K_objₑ, info = "SealDrive/v1/object" ‖ u8 object_type ‖ object_id, L = 32)`.
- **Segments:** an object holds one or more independently encrypted segments (each pack blob is a segment, so that byte ranges can be read).
- **Nonce** (12 bytes) = `purpose` (u32, big-endian) ‖ `counter` (u64, big-endian).

| Purpose | Value | Counter |
|---------|-------|---------|
| Pack blob | `0x00000001` | blob index, from 0 |
| Pack directory | `0x00000002` | 0 |
| Pack footer | `0x00000003` | 0 |
| Log segment payload | `0x00000004` | 0 |
| Checkpoint payload | `0x00000005` | 0 |

- **Associated data** for every segment = the 48-byte envelope header ‖ `object_id` (16) ‖ `vault_id` (16). Renaming, swapping, truncating or copying an object between vaults therefore fails authentication.
- An object key encrypts at most 2³² segments and at most 2³⁶ bytes in total, far below GCM limits.
- Each object key is used by exactly one writer, once. Objects are never re-encrypted in place: a rewrite creates a new object with a new salt.

## 4. Key slots

A key slot wraps the key bundle under a key-encryption key (KEK) derived from one credential. Byte format: [05](05-vault-format.md) §4.

### 4.1 Password slot (type 1)

```
pw    = UTF-8(NFC(password))                      // no trimming; at least 1 character; the core refuses a new password that is too weak (§4.1.1)
A     = Argon2id(pw, salt = slot.kdf_salt (16 B), m, t, p, out = 32)
KEK   = HKDF-SHA-256(salt = ∅, IKM = A, info = "SealDrive/v1/keyslot/password" ‖ slot_id, L = 32)
```

- Defaults: m = 131 072 KiB (128 MiB), t = 3, p = 1. These are also the **minimums for slot creation on every device, mobile browsers included**: a client MUST NOT create a slot with less memory or fewer passes. Minimum accepted when reading: m ≥ 65 536 KiB, t ≥ 2 (headroom for future suites). Maximum accepted: m ≤ 2 GiB, t ≤ 64, p ≤ 16, and m × t ≤ 4 GiB (32 passes at 128 MiB). One slot then takes at most about 2 s on a computer of 2026, so that a hostile one cannot freeze the client.
- A device that cannot allocate 128 MiB for Argon2id (some low-memory phone browsers) cannot use password slots. The client shows a clear error and suggests the recovery key or a passkey instead: the core checks this allocation, because in WebAssembly a failed one otherwise ends the program.
- At slot creation the client MAY calibrate t (keeping m) to reach about 1 s on the current device, but never below the defaults.
- p = 1 keeps unlock times similar in single-threaded WASM.

#### 4.1.1 New passwords

The core checks a new password, for every client: at least 12 characters, and a score of at least 1 of 4. The score estimates how many tries a program needs, from the character classes and the length, after common passwords, sequences, repetitions and dates are taken out. The clients show the score and a hint while the user types. Only the CLI has a way around the check (`--allow-weak-password`), for scripts. A password that already protects a vault is never checked: it always opens it.

### 4.2 Recovery slot (type 2)

- `R` = 32 random bytes, shown to the user once as **24 BIP-39 English words** (256 bits of entropy + 8-bit checksum), grouped 4 × 6 words.
- `KEK = HKDF-SHA-256(salt = slot.kdf_salt (16 B), IKM = R, info = "SealDrive/v1/keyslot/recovery" ‖ slot_id)`.
- No Argon2id is needed: the entropy is 256 bits.
- The client MUST ask the user to re-type 3 random words. The user can see the words again, or skip the question.

### 4.3 Passkey slot (type 3, WebAuthn PRF)

- At enrolment: create (or reuse) a discoverable credential with `extensions.prf`. Store `rp_id`, `credential_id` and a random 32-byte `prf_salt` in the slot.
- At unlock: `navigator.credentials.get({ allowCredentials: [credential_id], extensions: { prf: { eval: { first: prf_salt } } } })` → 32-byte PRF output `P`.
- `KEK = HKDF-SHA-256(salt = slot.kdf_salt (16 B), IKM = P, info = "SealDrive/v1/keyslot/passkey" ‖ slot_id)`.
- **Constraint:** PRF outputs are bound to the relying-party ID. A passkey slot works only from clients that use the same `rp_id`: the web app at that domain, and the macOS app when it declares that domain in its associated domains ([12](12-macos-app.md) §5). The UI MUST show the RP ID of each passkey slot.
- Security keys without PRF support (most older FIDO2 keys support `hmac-secret`, which PRF maps to) cannot be enrolled; the UI says so.

### 4.4 Wrapping

```
nonce = 12 random bytes
AAD   = vault_id ‖ the slot file bytes from offset 0 up to (not including) the wrapped ciphertext
ct    = AES-256-GCM(KEK, nonce, CBOR(KeyBundle), AAD)
```

**Changing or removing an unlock method does not revoke it.** The provider's version history, a backup or a sync client may keep the old slot object, and the old password still unwraps the same VMK from it. Key bundles saved by devices (Keychain, Windows Hello) also keep working. To revoke a password, passkey or recovery phrase, or a device, change it **with a master-key rotation** (`change_password_and_rotate`, `remove_key_slot_and_rotate`; [09](09-maintenance.md) §6.2) and then run migration. Every unlock method kept must be provided again, since a slot can only be rewrapped with its own credential. After the rotation, the old credential opens the vault read-only, sees only data from before the rotation, and saved bundles are refused. Data not yet migrated, and old copies kept by the provider, stay readable with the old key ([03](03-threat-model.md) §7).

Slots are immutable. Any change (password change, new epoch) writes a **new** slot object with a new `slot_id`, salt and nonce. Before upload, parse the encoded slot and unwrap the bundle for this vault with the already derived KEK. Read the stored slot back and require a byte-for-byte match. Only retire the old slot after the replacement passes both checks ([08](08-file-operations.md) §8). This does not require a second password derivation.

### 4.5 Unlock algorithm

1. List `keys/`; parse every slot. One that can't be read or parsed, that is too large, or whose Argon2id parameters are refused, never keeps the others from being tried. If none opens the vault, its error is shown when it may be the reason, rather than "wrong password".
2. For the chosen credential type, try each slot of that type: derive the KEK and try to unwrap. Argon2id runs once per password slot (slots have different salts).
   - The cheapest slots (m × t) are tried first: slots that the provider adds, and that cost more than the real one, do not delay it. All are tried until one opens, whatever they cost: a correct password is never refused because a slot was left out.
   - Once one is open, the others are only tried to find newer keys (after an interrupted rotation), those with the newest epoch first, for at most 4 GiB of m × t in all.
   - What remains: with a wrong password, or with many slots as cheap as the real one, the time grows with the number of slots. The provider can delete the slots as well.
3. The slot's associated data starts with the vault ID, which the bundle also holds. So a slot is enough, even if the vault has lost its marker ([05](05-vault-format.md) §2): decrypt the bundle without checking its tag, read only `vault_id`, then authenticate the bundle with this ID. Nothing else is used before this succeeds. The ID must be the marker's, if there is one.
4. If unwrap fails on every slot: "wrong password" (no detail on which slot).

### 4.6 macOS Keychain cache

Not a vault slot. The unwrapped key bundle is stored in the macOS Keychain on that Mac only ([12](12-macos-app.md) §4). Removing the vault from the Mac, or a rotation, deletes or replaces it.

## 5. Chunk IDs

`chunk_id = HMAC-SHA-256(K_chunk_d, plaintext_chunk)`, where `d` is the dedup epoch. Readers MUST recompute it after decryption and decompression, and compare in constant time. This binds every blob to the index entries that reference it.

## 6. Local secrets in memory

- Rust types holding keys implement `Zeroize` + `ZeroizeOnDrop` and do not implement `Debug`/`Display`.
- Buffers that hold keys, passwords or recovery phrases are allocated at their final size: one that grows leaves a copy in the freed block. The `zeroize` features of the cipher, MAC and hash libraries are on.
- C API: secrets SHOULD be exchanged as bytes (`sd_vault_create_secret`, `sd_vault_unlock_secret`, `sd_vault_export_key_bundle`), not in JSON, whose strings the caller cannot erase. The macOS app does so, and holds keys in `SecretData`, erased when released. The Windows app still uses JSON.
- Swift strings cannot be erased either: a typed password and a displayed recovery phrase stay in memory until macOS reuses or clears the freed block. A test (`SecretMemoryTests.swift`) searches the process's memory for secrets after locking.
- Native builds MAY `mlock` key pages. WASM linear memory cannot be locked; it is zeroized on lock, and the worker is terminated and recreated.
- Passwords and PRF outputs passed from JavaScript are copied into WASM memory and the JS `Uint8Array` is overwritten with zeros right away. Password `<input>` fields are cleared after use. JS strings cannot be wiped; this is a known limitation.

## 7. Library mapping

| Primitive | Rust (native & WASM) | Optional Web Crypto | Swift side |
|-----------|----------------------|---------------------|-----------|
| AES-256-GCM | `aes-gcm` (RustCrypto) or `aws-lc-rs` (native) | `SubtleCrypto.encrypt({name:"AES-GCM"})` | not used: the Rust core does all crypto |
| HKDF / HMAC / SHA-256 | `hkdf`, `hmac`, `sha2` | yes | — |
| Argon2id | `argon2` | no (WASM only) | — |
| CSPRNG | `getrandom` | `crypto.getRandomValues` | — |
| WebAuthn PRF | — | `navigator.credentials` | `ASAuthorizationPlatformPublicKeyCredentialProvider` (PRF, macOS 15+) |

The `CryptoProvider` trait lets the WASM build delegate bulk AES-GCM to Web Crypto if benchmarks show it is faster than the WASM SIMD implementation. Both MUST produce identical output (checked by the test vectors).

## 8. Crypto agility

### 8.1 Suite registry

| Suite ID | Status | AEAD | KDF | Chunk MAC | Password KDF |
|----------|--------|------|-----|-----------|--------------|
| `0x0000` | reserved (invalid) | | | | |
| `0x0001` | **current** | AES-256-GCM, per-object HKDF keys | HKDF-SHA-256 | HMAC-SHA-256 | Argon2id |
| `0x0002`–`0x00FF` | reserved for future standard suites (for example AES-256-GCM-SIV, XChaCha20-Poly1305, a key-committing AEAD) | | | | |
| `0xFF00`–`0xFFFF` | reserved for experiments; MUST NOT appear in production vaults | | | | |

### 8.2 Rules

1. Every encrypted object and every key slot carries its suite ID. Readers dispatch on it.
2. The vault setting `crypto.write_suite` names the suite that writers MUST use for new objects. A client that does not implement it MUST open the vault read-only ([02](02-architecture.md) §8).
3. Changing `write_suite` (or the write epoch) starts **migration** ([09](09-maintenance.md) §6): objects with another suite or epoch are rewritten incrementally. During migration, objects of both suites are readable.
4. A suite is never removed from the reader code while it may exist in the wild. A suite found to be broken is marked "deprecated"; clients then warn and offer migration at once.
5. Argon2id parameters are per slot. Raising them means writing new slots.
6. Every suite MUST come with published test vectors ([13](13-testing.md) §2) before it is enabled.

## 9. Post-quantum status

Reviewed in December 2026 against NIST IR 8547 (final, October 2026), NIST's statement of 3 December 2026, and the [CIRG assessment](https://cirg.org/statements/1/) of the module-lattice results published on 30 November 2026.

**Vault data.** Every primitive of suite `0x0001` is symmetric, with 256-bit keys or outputs: AES-256-GCM, HKDF-SHA-256, HMAC-SHA-256, SHA-256 and Argon2id. NIST IR 8547 puts AES-256 in security category 5 (the highest), and does not expect to move away from its approved symmetric primitives as part of the post-quantum transition. A copy of a vault taken today stays protected against a quantum computer; its strength is still the strength of its unlock methods (password, §4.1).

**Around the vault.** Public-key cryptography appears only in these places:

| Where | Algorithm | Post-quantum? | What a quantum attacker gains |
|-------|-----------|---------------|-------------------------------|
| HTTPS to the server ([11](11-server.md)) | The TLS of the browser and of the proxy in front of the server. Only the web app uses the network. | Yes when both support the hybrid key exchange X25519MLKEM768 ([11](11-server.md) SRV-SEC-07). Certificates are classical. | With a classical key exchange, recorded traffic can be decrypted later. It carries only encrypted objects, and the access pattern. Forging a certificate needs a quantum computer at connection time. |
| Passkey slots (§4.3) | The PRF output is an HMAC-SHA-256 computed by the authenticator. The credential's own signature (ES256, EdDSA or RS256) is never checked: no server is involved. | The PRF secret: yes. Its transport to a roaming authenticator: no. CTAP2 encrypts the PRF input and output with an ECDH P-256 shared secret, and the hybrid (phone) transport uses a P-256 handshake through a relay. | Recording that exchange (USB, NFC, Bluetooth or the hybrid relay) would later reveal the PRF output, and so the slot's KEK. Platform authenticators (built into the device) are not exposed this way. |
| Windows Hello unlock ([16](16-windows-app.md) §4.2) | A deterministic RSA-2048 signature is the key material | No | Recovering the RSA key from its public key yields the signature, so the gesture and the TPM no longer protect the remembered key bundle. Only DPAPI (symmetric, tied to the user's account) still does. |
| Signed web releases ([10](10-web-app.md) §9) | Ed25519 | No | A forged release signature, but only once such a computer exists: nothing recorded today helps. |
| macOS Keychain cache (§4.6) | Apple's Data Protection keychain (AES-256) | Yes (symmetric) | Nothing. |

**Rules for new uses.**

1. A new public-key mechanism (for example sharing) MUST be hybrid: a classical algorithm and a NIST post-quantum one, so that breaking either alone is not enough. Data it protects may be stored for years, so use the highest category the use allows (ML-KEM-1024, ML-DSA-87). CIRG recommends this after the 2026 module-lattice results, which do not threaten ML-KEM or ML-DSA in practice but lower confidence in structured lattices. Its suite MUST be replaceable (§8), so that a scheme on another mathematical basis can be added without a format change.
2. Clients MUST NOT pin classical TLS groups or cap TLS at 1.2: the TLS library's defaults offer the hybrid group first.
3. Replacing Ed25519 for release signing, and the RSA key of the Windows Hello unlock, waits for platform support (Web Crypto, Windows Hello). Until then, these limitations are documented where each method is described.
