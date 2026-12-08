# AKE-POKE-ENT: client, server, and reproducible experiments

This research package implements the manuscript's three-KEM, three-message AKE at the default level-1 profile. It includes **real isogeny-based POKE encryption**, an explicit Fujisaki–Okamoto (FO) KEM wrapper with full re-encryption and implicit rejection, SHA3-256 transcripts, the two SHAKE256 derivation stages, directional HMAC-SHA3-256 confirmations, offline key pinning, and a stateless cookie challenge. A separate ML-KEM-512 backend runs the same AKE for comparison.

## Read this before interpreting results

The implementation follows the manuscript's **protocol equations and operation distribution**, but is **not a reproduction of its compressed Implementation-2 codec**. The supplied public POKE C code and our affine codec yield **1,120-byte public keys and 1,264-byte ciphertexts**. The paper's 273/267-byte values are literature reference sizes, not sizes achieved by this implementation. Do not present the included runs as reproducing the paper's 62.8% bandwidth saving, 545.2/198.6 ms endpoint times, or 4.8/5.1 MB memory figures.

The C PKE is experimental code, not a hardened cryptographic library. The adapter checks canonical field encodings, nonsingular curves, points on curves, and distinct basis points. It does **not** establish full torsion-basis consistency, supersingularity, or the weak-key exclusion conditions mentioned in the paper. Its FO wrapper, including the exact field serialization, is a concrete research instantiation, not an interoperable or independently audited implementation of the cited compressed POKE-KEM variant. Native secret-dependent arithmetic is not claimed constant-time. Python drops secret references but cannot guarantee physical erasure. Consequently the executable is for isolated experiments; passing tests is not a ROM/QROM proof or a production-security certification.

## 1. Files and responsibilities

| File | Responsibility |
|---|---|
| `provision.py` | Offline key generation and pinned identity configuration |
| `client.py` | Client initiation, optional cookie echo, M2 verification, M3 confirmation |
| `server.py` | Bounded UDP server, cookie filtering, pending-state timeout, M3 verification |
| `ake/protocol.py` | Transcript, F1/F2, MACs, client/server states, cookie epochs |
| `ake/codec.py` | LP32 encoding, strict message framing, bounds |
| `ake/kem.py` | Real POKE PKE/FO adapter and real ML-KEM-512 baseline |
| `native/poke_bridge.c` | Portable public-field serialization and C PKE calls |
| `scripts/build_poke.py` | Build level-1 POKE sources and the shared adapter |
| `benchmark.py` | Raw per-session and per-primitive timing, measured payload sizes, metadata |
| `tests/` | Protocol rejection tests and real loopback UDP tests |
| `vendor/poke/` | POKE source snapshot and original notices/licenses |
| `results/` | Actual execution records from the supplied environment |
| `PROTOCOL_MAPPING.md` | Exact correspondence with the manuscript and choices filling specification gaps |

## 2. Install on Ubuntu/Debian x86-64

Tested environment: Linux x86-64, Python 3.12, GCC 14, GMP, CMake 4.5.1. Use Ubuntu 22.04 or newer with Python 3.10+ supported by the dependency wheels; Python 3.12 is the tested choice. On Windows, use WSL2 Ubuntu. The supplied native build explicitly targets x86-64 Linux; other architectures need build flags and validation.

From the `code` directory:

```bash
sudo apt-get update
sudo apt-get install -y build-essential libgmp-dev python3 python3-venv python3-pip
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python scripts/build_poke.py
```

The final command must print a path ending in `build/libake_poke.so`. It compiles the actual POKE PKE, not a mock or an ML-KEM replacement. Precomputed level-1 constants are included, so SageMath and `make precomp` are not needed. Static archives are linked in a group followed by `-lgmp`; this avoids the upstream test executable's GMP link-order problem with current GNU linkers.

A CMake warning about a missing `sage` executable is harmless if no precomputation target is invoked. If `libgmp` cannot be found, install `libgmp-dev`. If CMake is unavailable after installation, the script deliberately uses `python -m cmake`, not a shell PATH alias. If an old shared library is loaded after changing C sources, rerun the build command and restart Python processes.

## 3. Provision once, outside handshake measurements

```bash
python provision.py --backend poke --out credentials-poke
```

This creates two files in a private directory:

- `credentials-poke/client.json`: client's static secret, its identity, and pinned server identity/public key.
- `credentials-poke/server.json`: server's static secret and registered client public key.

The tool creates files with mode 0600 and refuses to overwrite an existing directory. Generate a fresh directory for a new enrollment. Transfer each file only to its intended endpoint through a trusted channel. No certificate download or unauthenticated key discovery occurs during the handshake. For more clients, provision unique identities and add their public keys to the server directory; the single-client utility is an experiment fixture, not an MDM enrollment service.

The configuration pins a context that includes the suite and a digest of the POKE parameter file. Both machines must use the same source package, backend, context, and credentials. Never give the server configuration to the client or include generated credentials in a publication archive.

## 4. Run client and server locally

Terminal 1:

```bash
source .venv/bin/activate
python server.py --config credentials-poke/server.json \
  --bind 127.0.0.1 --port 9444 --cookie always \
  --metrics server_poke.jsonl
```

Wait for the `ready` JSON line. Terminal 2:

```bash
source .venv/bin/activate
python client.py --config credentials-poke/client.json \
  --host 127.0.0.1 --port 9444 --timeout 10
```

Expect `client_accepted` in Terminal 2 and `server_accepted` in Terminal 1. **Check both:** the three-message protocol has no fourth server acknowledgement. A client's local acceptance does not prove delivery of M3. The programs deliberately do not print the session key or a public hash of it. The in-process tests check equality directly.

Use Ctrl+C to stop the server. For one accepted session and automatic exit, add `--max-sessions 1`. The UDP prototype performs the core AKE; it does not implement a VPN, RADIUS, 802.1X integration, traffic encryption, resumption, or reliable transport. Non-cookie packet loss causes a timeout; start a new session with fresh randomness. Do not reuse an ephemeral secret after an abort.

## 5. Run across two authorized laboratory computers

1. Install and build the same package on both machines.
2. Provision keys offline and copy only `client.json` to the client and `server.json` to the server.
3. On the server, bind to its laboratory interface, for example:

```bash
python server.py --config credentials-poke/server.json \
  --bind 192.168.10.10 --port 9444 --cookie always \
  --metrics server_poke.jsonl
```

4. Allow UDP port 9444 between these two laboratory addresses in your existing firewall policy.
5. On the client:

```bash
python client.py --config credentials-poke/client.json \
  --host 192.168.10.10 --port 9444 --timeout 10
```

Replace the example IP with the server's actual laboratory IP. Each datagram must fit the path MTU or IP fragmentation occurs. The uncompressed POKE packets are larger than a usual Ethernet MTU, so report fragmentation when interpreting network latency or packet-capture bytes. No load-generation command against external hosts is included.

## 6. Cookie modes and bounded state

```bash
# Three core messages; no cookie challenge
python server.py --config credentials-poke/server.json --cookie off

# Always require source reachability before expensive POKE processing
python server.py --config credentials-poke/server.json --cookie always

# Activate when pending M3 states reach the threshold
python server.py --config credentials-poke/server.json \
  --cookie auto --threshold 8 --max-pending 64 --ttl 10

# Deterministically exercise the automatic branch with one client
python server.py --config credentials-poke/server.json --cookie auto --threshold 0
```

The server performs envelope/length/identity checks, verifies or issues a cookie, then performs point decoding and KEM operations. Cookie challenges retain no per-request AKE state; socket buffers and global epoch secrets still exist. Epoch duration is 60 seconds; the immediately preceding epoch is accepted to tolerate boundary crossings. The MAC covers canonical source IP, client ID, nonce, and an eight-byte big-endian epoch.

Cookies provide source reachability, not client authentication or general DoS prevention. A reachable requester can return a cookie. The single worker also cannot receive new packets while executing a native KEM operation. `auto` counts pending handshakes awaiting M3 rather than a measured CPU load. Use `always` for reproducible cookie experiments. Pending state is capped, expires after `--ttl`, and exact M1 retransmissions from the same address reuse the cached M2. A bounded, short-lived completed-nonce cache rejects recent completed M1 replays. Expired replay-cache entries may cause computation again, but a new server nonce prevents reuse of an old M3.

## 7. Functional and negative tests

```bash
python -m unittest discover -s tests -v
```

Tests exercise both real KEM backends, matching session keys, wrong pinned keys, unknown identities, altered transcript nonce, altered server/client MACs, server-ID mismatch, one-use client state, malformed framing, KEM implicit rejection, cookie IP/identity/expiry binding, and network handshakes with cookies off, always on, and automatic activation. Provisioning for network tests uses temporary files which are deleted afterwards.

The POKE tests take longer because they execute real isogeny operations. The included `results/test_results.txt` records the checks actually run. Tests cannot establish computational security, constant-time behavior, weak-key exclusion, or secure erasure.

## 8. Measure cryptographic and endpoint computation

Run these in separate processes on the same idle machine:

```bash
python benchmark.py --backend poke --warmup 5 --iterations 100 \
  --out results/local-poke
python benchmark.py --backend mlkem512 --warmup 20 --iterations 1000 \
  --out results/local-mlkem512
```

Each output directory contains:

- `sessions.csv`: one row per completed handshake, split client/server wall and process CPU time, cookie generation-plus-verification time, exact serialized UDP payload bytes, and whole-process peak RSS.
- `primitives.csv`: individual KeyGen, Encaps, and Decaps wall times.
- `summary.json`: means, medians, sample standard deviations, nearest-rank p95, iteration count, warm-up count, Python/platform/CPU metadata, actual key/ciphertext sizes, and exact context.

Static key generation and pinned-key loading are outside session timers. Timed client work is one ephemeral KeyGen, one Encaps, and two Decaps plus symmetric and validation work. Timed server work is two Encaps and one Decaps plus symmetric and validation work. Each POKE Decaps includes **full PKE re-encryption**. Do not substitute the faster upstream `check_ct` path when comparing these timings.

The session benchmark calls endpoints sequentially in one process, with no network. `total_ms` is the sum of the measured endpoint computations, not a network round-trip measurement. Setup still occurs between samples but is outside the measured intervals. Cookie timing includes Python dispatch, rotation when needed, generation and verification; it is not a native HMAC-only microbenchmark. Primitive samples follow session samples and may have different thermal/cache conditions.

For a laptop/server pair, run the benchmark independently on each device. Use the laptop's `client_ms` and the server's `server_ms` to construct a clearly labeled split-host estimate; do not describe this sum as a directly observed end-to-end latency. Preserve both raw CSV sets and exact hardware descriptions.

### Memory interpretation

`process_peak_rss_kib` is Linux `getrusage(RUSAGE_SELF).ru_maxrss`: the high-water mark of the **whole Python process**, including interpreter, native modules, provisioning, and previous samples. It is not per-session incremental RAM, and subtracting two high-water marks does not yield per-session memory. Python `tracemalloc` would also miss most GMP/C allocations, so it is deliberately not used to claim native peak RAM.

For independent endpoint RSS observations:

```bash
/usr/bin/time -v python server.py --config credentials-poke/server.json \
  --cookie always --max-sessions 1 --metrics results/server_once.jsonl
```

In another terminal:

```bash
/usr/bin/time -v python client.py --config credentials-poke/client.json
```

Record maximum resident set size as whole-process memory. For true native allocation profiling, use a tool such as Valgrind Massif in a separate run, and do not mix instrumented timing with normal timing.

## 9. Measure network completion

Start the server with `--max-sessions 30` and a new metrics filename, then run on the client:

```bash
for i in $(seq 1 30); do
  python client.py --config credentials-poke/client.json \
    --host 127.0.0.1 --port 9444 --timeout 10
 done > client_network.jsonl
```

Use the server's actual IP for a two-machine test. Verify 30 server acceptance rows. Client `wall_ms` starts before ephemeral KeyGen and ends after sending M3; it includes network waits and cookie RTT, but excludes Python startup/configuration loading. Client `process_cpu_ms` excludes network waiting. Server timings sum its M1 processing and M3 verification, excluding time waiting for M3. Server byte counters describe the accepted core exchange; client counters include cookie challenge and retry traffic. For packet-loss/timeout experiments, record failures explicitly rather than discarding them from latency statistics.

## 10. Communication accounting

| Quantity | Compressed reference in paper | Supplied POKE affine codec | ML-KEM-512 backend |
|---|---:|---:|---:|
| Public key | 273 | 1,120 | 800 |
| Ciphertext | 267 | 1,264 | 768 |
| Core cryptographic payload `pk + 3*ct + 128` | 1,202 | 5,040 | 3,232 |
| Three serialized messages, with the supplied two 16-byte IDs | Not defined by paper codec | 5,131 | 3,323 |
| Serialized exchange with one cookie challenge and full M1 retry | Not defined by paper codec | 7,661 | 5,037 |

All values are bytes. The wire codec uses a five-byte envelope plus one four-byte length prefix per field. These counters are UDP **payload** bytes; they exclude UDP/IP/link-layer headers and fragmentation overhead. The paper's `+64` counts two cookie values only. A complete retry also retransmits M1, which the code counts. Its claimed total of 1,257 bytes has no fully specified wire codec and is not reproduced here.

## 11. Reproducibility and publication reporting

Keep CPU model, RAM, OS/kernel, CPU governor/turbo state, core affinity, Python and package versions, compiler version/flags, source hashes, raw samples, warmups, failures, and network topology. Suggested metadata commands:

```bash
python --version
python -m pip freeze
cc --version
uname -a
lscpu
free -h
sha256sum build/libake_poke.so
```

Use an idle system, fixed power settings, and separate runs. A possible Linux affinity-controlled run is `taskset -c 2 python benchmark.py ...`; choose an available core and record it. Do not infer the paper's specific i7/Dell performance from this environment. The included short POKE run and longer ML-KEM run are execution evidence, not a controlled equal-sample comparison or results from those machines.

## 12. Upstream source and licensing

POKE source: https://github.com/gusgkr0117/poke . Original POKE PKE reference: https://github.com/andreavico/POKE-PKE . KEM reference: https://eprint.iacr.org/2025/1616 . The vendored snapshot includes its original Apache-2.0 license, notices, and individual file notices. Source identities and hashes are recorded in `VENDOR_PROVENANCE.json`. GMP is dynamically linked and retains its own licensing. ML-KEM-512 is supplied by the separately installed `pqcrypto` package, whose license and backend notices apply.

Our code calls upstream PKE `keygen`, deterministic `encrypt`, and `decrypt`, not upstream `encaps`/`decaps`. This allows full canonical-ciphertext re-encryption and includes the encrypted-message bytes in the FO binding. All choices and remaining deviations are documented in `PROTOCOL_MAPPING.md`.
