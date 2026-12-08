# Manuscript-to-code correspondence

This document distinguishes protocol fidelity from primitive/codec interoperability and implementation hardening.

## Default cryptographic profile

| Manuscript object | Implementation |
|---|---|
| Static `(pk_C, sk_C)` and `(pk_S, sk_S)` | `provision.py`; only public peer keys are shared |
| Ephemeral `(pk_e, sk_e)` | `Client.start`, new key pair per handshake |
| `Encaps(pk_S) -> (ct_S, K_S)` | `Client.start` |
| `Decaps(sk_S, ct_S)` | `Server.respond` |
| `Encaps(pk_e) -> (ct_e, K_e)` | `Server.respond` |
| `Encaps(pk_C) -> (ct_C, K_C)` | `Server.respond` |
| Two client decapsulations | `Client.finish` |
| `h2` | `digest` in `ake/protocol.py`, SHA3-256 of nine LP32 fields in manuscript order |
| `F1` | SHAKE256 of LP32(`AKE-POKE-ENT/hs/v1`, `K_S`, `K_e`, `h2`), 32 bytes |
| `F2` | SHAKE256 of LP32(`AKE-POKE-ENT/keys/v1`, `K_hs`, `K_C`, `h2`), 96 bytes |
| Key split | First, second, third 32-byte segments: session, server-MAC, client-MAC |
| `tau_S` | HMAC-SHA3-256(`k_mac_S`, LP32(`S_Conf`, `h2`)) |
| `tau_C` | HMAC-SHA3-256(`k_mac_C`, LP32(`C_Conf`, `h2`, `tau_S`)) |
| Nonces | Independent 32-byte OS-generated values |
| `Encode` | Each field preceded by uint32 big-endian byte length; no field-count prefix |
| Cookie | HMAC-SHA3-256 over LP32(source IP text, client ID bytes, nonce, uint64 big-endian epoch) |
| Cookie exclusion | Excluded from `h2`, `F1`, and `F2`; identical initial core M1 is echoed |
| Client acceptance | Only after verifying `tau_S`; sends `tau_C` without waiting for an extra ACK |
| Server acceptance | Only after verifying `tau_C`; no fourth AKE message |

## Concrete POKE KEM instantiation

The vendored source's level-1 parameter file and precomputed arithmetic are used unchanged. The file contains its actual prime, and `ec_params.h` reports exponents 128, 162, 18. The source parameter file's SHA3-256 digest is part of the pinned context. This does not assert byte-for-byte agreement with every algebraic and codec choice called “Implementation 2” by the cited paper.

1. Generate the upstream PKE key pair.
2. Store a full FO secret as `raw_PKE_sk || s || encoded_pk`, where `s` is 32 random bytes. The raw PKE secret is local to the x86-64 ABI and is never sent over the network.
3. Encapsulate by sampling a 32-byte `m`, setting `r = SHAKE256(m,32)`, encrypting deterministically with the upstream `encrypt(pk,m,r)`, and computing `K = SHAKE256(LP32(m,ct),32)`.
4. Decapsulate by decoding and decrypting, recomputing `encrypt(pk,m',SHAKE256(m',32))`, and comparing the entire canonical ciphertext. Return `SHAKE256(LP32(m',ct),32)` if valid, otherwise `SHAKE256(LP32(s,ct),32)`. Wrong-length messages are rejected at the protocol boundary; algebraically invalid fixed-length encodings cause the implicit-rejection path where the native parser can reject safely.

These G/H encodings complete details not fixed at the byte level by the manuscript. They must be reviewed before claiming the exact cited reduction applies to this concrete primitive. This wrapper deliberately uses full re-encryption, rather than upstream's partial ciphertext checking and hashing interface. It should not be labeled a validated distribution of the paper's POKE-KEM.

## Uncompressed canonical public codec

At this source snapshot `FP_ENCODED_BYTES = 56`. One extension-field element is 112 bytes, comprising the upstream canonical encodings of its real and imaginary parts. Encoded public objects use affine coordinates; no C struct padding or pointer is transmitted. Decoding round-trips each field encoding and rejects noncanonical forms.

- Public key: one normalized curve A coefficient followed by three bases `PQ2`, `PQ3`, `PQxy`, each encoded as affine x coordinates of `P`, `Q`, `P-Q`. Total: `10 * 112 = 1120` bytes.
- Ciphertext: normalized A coefficients of `EB` and `EAB`, then bases `PQ2_B`, `PQxy_B`, and `PQ2_AB`, then the 32-byte encrypted message. Total: `11 * 112 + 32 = 1264` bytes.
- A normalized curve is reconstructed with `C=1`; each affine point with `Z=1`. Public validation is limited to canonical encoding, curve nonsingularity, curve membership, and distinct P/Q; it is not a complete POKE public-key validation algorithm.

Compression to 273/267 bytes is **not implemented**. Neither padding an unrelated KEM nor truncating these encodings would reproduce that profile. The benchmark reports these actual lengths, never the compressed reference sizes.

## Transport choices filling gaps in the manuscript

The transport is IPv4 UDP. Each packet begins with ASCII `APE1` and one type byte, followed by LP32 fields:

| Type | Message | Fields |
|---|---|---|
| 1 | M1 | `id_C, n_C, pk_e, ct_S, cookie` |
| 2 | M2 | `id_S, n_S, ct_e, ct_C, tau_S` |
| 3 | M3 | `tau_C` |
| 4 | Cookie challenge | `cookie` |

The optional cookie slot is an empty field in the base M1. Version and suite are pinned offline rather than negotiated. Context is never silently selected from an untrusted packet. The sender's address/port indexes server pending state, so the harness allows one active handshake per client socket. Identities are byte strings, at most 64 bytes for a client identity. The default provisioning fixture uses two 16-byte ASCII IDs.

Cookies use the observed IP only, not UDP port. Current and previous epoch keys are retained globally; no epoch value is added to the challenge because the server checks both. The paper does not specify IP or epoch encodings, so this implementation fixes canonical ASCII IPv4 and uint64 big-endian respectively.

## Scope and remaining work

- Only the level-1, 32-byte-MAC-tag profile is implemented. The manuscript's larger level-3/5 tags require separately defined suites and primitives.
- The server is a bounded single worker; it is not a scalable multithreaded authentication service.
- Pure Python secret objects cannot meet the manuscript's guaranteed erasure assumption. Full native secret ownership and explicit memory handling are needed before claiming implementation-level PFS under memory compromise.
- Complete torsion, basis, and weak-key validation, constant-time native arithmetic, reliable delivery, packet-size/MTU handling, and independent review remain outside this research harness.
- The benchmark validates functional agreement and reports real measurements. It does not prove ROM/QROM bounds, KCI, or the strength of the underlying isogeny assumptions.
