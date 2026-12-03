# Implementation of Encryption-Based Enforcement of a Partial-Order Model for Data Flow Security

Honours Computer Science research project | Python prototype

## Overview

This project investigates how encryption can enforce a graph-based information-flow policy independently of the underlying communication network. It integrates a partial-order data-flow security model with the prime-based hierarchical key-assignment scheme proposed by Selim G. Akl and Peter D. Taylor (1983).

The primary implementation allows each security class to hold one private credential and derive the keys of classes whose information it is authorized to access. A second implementation, **direct key distribution**, serves as a baseline: each class receives every key it is authorized to use.

Both schemes enforce the same confidentiality policy. The comparison investigates whether reducing the number of private key assignments also reduces storage in bytes, and what computational cost key derivation introduces.

This is an educational research prototype, not a production security system.

### Project objectives

1. Convert directed information-flow policies into partial orders and security labels.
2. Implement Akl–Taylor key assignment and encryption-based enforcement.
3. Validate authorized and unauthorized decryption across different graph structures and sizes.
4. Compare Akl–Taylor with direct key distribution in terms of key storage, runtime and functional correctness.
5. Visualize experimental outcomes and identify practical trade-offs and limitations.

## Contents

- [Getting started](#getting-started)
- [Project structure](#project-structure)
- [1. Data-flow security model](#1-data-flow-security-model)
- [2. Akl–Taylor key assignment](#2-akltaylor-key-assignment)
- [3. Message encryption](#3-message-encryption)
- [4. Worked example](#4-worked-example)
- [5. Basic correctness tests](#5-basic-correctness-tests)
- [6. Graph scalability experiments](#6-graph-scalability-experiments)
- [7. Direct key distribution baseline](#7-direct-key-distribution-baseline)
- [8. Comparative evaluation](#8-comparative-evaluation)
- [9. Findings and limitations](#9-findings-and-limitations)
- [References](#references)

## Getting started

Requires Python 3.10 or later and the dependencies listed in `requirements.txt`: NetworkX, cryptography, Matplotlib and Pillow.

Run all commands below from the project root (the directory containing `main.py`). Optionally create a virtual environment:

```bash
python -m venv .venv
```

Activate it using `.venv\Scripts\Activate.ps1` in Windows PowerShell or `source .venv/bin/activate` on macOS/Linux.

```bash
python -m pip install -r requirements.txt
python main.py
python -m unittest discover -s basic_graph -p "test_scheme.py" -v
```

The demo prints public exponents and attempts to decrypt messages for every source-recipient pair in a four-entity network.

## Project structure

```text
Honours_Project/
├── policy.py                       # Graph preprocessing and security labels
├── akl_taylor.py                   # Prime-based key assignment and derivation
├── encryption.py                   # HKDF-SHA256 and Fernet encryption
├── main.py                         # Four-entity demonstration
├── basic_graph/
│   ├── test_scheme.py              # Unit tests
│   ├── visualize_tests.py          # Static test visualization
│   ├── animate_tests.py            # Animated test visualization
│   └── figures/                    # PNG and GIF outputs
├── complex_graphs/
│   ├── test_scalability.py          # Exhaustive graph experiments and generator
│   ├── visualize_scalability.py    # Scalability plots
│   ├── animate_scalability.py      # Separate GIF per graph family
│   ├── scalability_results.csv
│   └── figures/
├── comparison/
│   ├── direct_distribution.py      # Direct key distribution baseline
│   ├── benchmark.py                # Storage, runtime and correctness comparison
│   ├── visualize_comparison.py     # Comparative plots
│   ├── comparison_results.csv
│   ├── comparison_results.environment.txt
│   └── figures/
├── requirements.txt
└── README.md
```

## 1. Data-flow security model

A directed edge `A -> B` means that information originating at A is permitted to reach B. Indirect paths also permit information flow, and every entity may access its own information.

The policy graph describes authorized flows, not physical network connectivity. The implementation assumes a single type of entity and does not distinguish read and write permissions.

`policy.py` constructs the model as follows:

1. Build a directed graph from the entities and channels.
2. Find strongly connected components (SCCs), grouping mutually reachable entities into equivalence classes.
3. Collapse each SCC into a single vertex to form a directed acyclic condensation graph.
4. Assign each class a security label containing itself and all its ancestor classes.

Reflexive reachability on the condensation graph is a partial order: it is reflexive, transitive and antisymmetric. For source class $i$ and recipient class $j$, information flow is permitted exactly when:

$$Lab(i) \subseteq Lab(j)$$

Equivalently, $i$ belongs to $Lab(j)$. Entities within the same SCC share a security class and credential.

```mermaid
flowchart TD
    A[Directed policy graph] --> B[Strongly connected components]
    B --> C[Condensation graph and partial order]
    C --> D[Security labels]
    D --> E[Akl-Taylor key assignment]
    D --> F[Direct key distribution baseline]
    E --> G[Authenticated encryption and decryption]
    F --> G
    G --> H[Correctness, storage and runtime evaluation]
```

## 2. Akl–Taylor key assignment

`akl_taylor.py` implements the prime-based construction described in Section 3.2 of the original paper [1]. Let $C$ be the set of security classes.

### 2.1 Public exponents

Assign a distinct prime $p_c$ to each class $c$. For class $i$, compute the product of primes belonging to classes outside its security label:

$$t_i = \prod_{c \in C \setminus Lab(i)} p_c$$

The empty product is 1. The label inclusion rule becomes a divisibility rule:

$$Lab(i) \subseteq Lab(j) \iff t_j \mid t_i$$

### 2.2 Private credentials

A trusted authority generates a 2048-bit composite modulus $M=pq$, where $p$ and $q$ are large primes, and selects a random master secret $K_0$ coprime to $M$. The private credential for class $i$ is:

$$K_i = K_0^{t_i} \bmod M$$

The modulus and exponent directory are public; class secrets are private. The RSA library is used only to generate the composite modulus, not to encrypt messages.

### 2.3 Authorized key derivation

A recipient in class $j$ can derive the source class $i$ key when $t_j$ divides $t_i$:

$$K_i = K_j^{t_i/t_j} \bmod M$$

This follows because $(K_0^{t_j})^{t_i/t_j}=K_0^{t_i}$. Python's three-argument `pow()` performs modular exponentiation. If the quotient is not an integer, `derive()` raises `ValueError`.

The divisibility check is an implementation of the authorized derivation rule, not the cryptographic security boundary by itself. Resistance to unauthorized derivation depends on the construction's modular-root hardness assumptions.

## 3. Message encryption

`encryption.py` converts a class secret into a fixed-width byte string (the modulus width), then derives a 32-byte symmetric key using HKDF-SHA256. Fernet provides authenticated symmetric encryption.

1. The source encrypts its message using its own class secret.
2. The ciphertext is made available to recipients regardless of the policy.
3. Each recipient attempts to derive the source's class secret using its own credential and the public parameters.
4. If derivation succeeds, the recipient derives the same symmetric key and decrypts the ciphertext.
5. Unauthorized derivation is rejected; attempting decryption with an incorrect symmetric key fails Fernet authentication.

HKDF and Fernet are modern implementation choices, not the original paper's message-encryption algorithms. The prototype simulates delivery in one process rather than implementing network transport.

## 4. Worked example

The default demonstration uses a diamond-shaped policy:

```mermaid
flowchart BT
    A --> B
    A --> C
    B --> D
    C --> D
```

| Class | Assigned prime | Security label | Public exponent |
|---|---:|---|---:|
| A | 2 | {A} | 105 |
| B | 3 | {A, B} | 35 |
| C | 5 | {A, C} | 21 |
| D | 7 | {A, B, C, D} | 1 |

B can derive A's key because 105 / 35 = 3, so $K_A=K_B^3 \bmod M$. C cannot use the authorized derivation formula to obtain B's key because 35 / 21 is not an integer.

Expected decryption outcomes (rows are sources, columns are recipients):

| Source | A | B | C | D |
|---|---|---|---|---|
| A | Yes | Yes | Yes | Yes |
| B | No | Yes | No | Yes |
| C | No | No | Yes | Yes |
| D | No | No | No | Yes |

There are nine authorized and seven unauthorized ordered pairs, including self-access. The demo also attempts to decrypt B's ciphertext directly with C's own key, bypassing the derivation check; Fernet rejects the wrong key.

To experiment with another policy, edit `nodes` and `edges` in `main.py`. Use unique, consistently typed entity identifiers and include all edge endpoints in `nodes`.

## 5. Basic correctness tests

```bash
python -m unittest discover -s basic_graph -p "test_scheme.py" -v
```

| Test | Verification |
|---|---|
| `test_pairs` | All 16 diamond-graph pairs agree with reachability; authorized derived secrets match the authority's secrets; unauthorized derivation and direct wrong-key decryption fail. |
| `test_collusion` | For each target in the diamond policy, the GCD of all unauthorized class exponents does not divide the target exponent. |
| `test_cycles` | Mutually reachable entities share a class; indirect access and isolated entities are represented correctly. |
| `test_tampering` | Fernet rejects a truncated ciphertext. |

The collusion test checks a mathematical condition from the original construction, not a simulated attack or a proof of security against all adversaries.

### Static visualization

```bash
python basic_graph/visualize_tests.py
```

Displays the policy graph, decryption matrix and unit-test summary; saves `basic_graph/figures/test_results.png`.

![Basic correctness results](basic_graph/figures/test_results.png)

### Animated visualization

```bash
python basic_graph/animate_tests.py --no-show
```

Remove `--no-show` to display the animation. Use `--output custom_animation.gif` to change the filename within `basic_graph/figures/`.

![Basic decryption animation](basic_graph/figures/test_animation.gif)

The animation illustrates encryption, simulated delivery and decryption outcomes. Animation playback time is not a performance measurement.

## 6. Graph scalability experiments

`complex_graphs/test_scalability.py` extends correctness testing to six graph families and four entity counts (10, 25, 50 and 100). The default graph-generation seed is 4106.

| Family | Structure |
|---|---|
| `chain` | One directed path; many indirect authorization relationships. |
| `tree` | Directed binary tree with edges from parent to child. |
| `sparse_dag` | Forward-only random edges with probability min(1, 3/n). |
| `dense_dag` | Forward-only random edges with probability 0.65. |
| `cyclic` | SCCs of up to five entities linked in one direction. |
| `disconnected` | Separate short chains with the final entity isolated. |

For each graph, NetworkX reachability supplies the expected authorization result for all $n^2$ ordered entity pairs. Authorized pairs must recover both the exact source secret and plaintext. Unauthorized pairs must fail the derivation check and direct decryption with the recipient's own key.

### Run experiments

```bash
python complex_graphs/test_scalability.py
python complex_graphs/visualize_scalability.py --no-show
```

For a smaller run, use a separate output file to preserve the full results:

```bash
python complex_graphs/test_scalability.py --sizes 10 25 --families chain tree --output complex_graphs/quick_results.csv
```

### Recorded results

The included [scalability CSV](complex_graphs/scalability_results.csv) contains 24 configurations:

| Entities per graph | Graph families | Ordered pair checks | Mismatches |
|---:|---:|---:|---:|
| 10 | 6 | 600 | 0 |
| 25 | 6 | 3,750 | 0 |
| 50 | 6 | 15,000 | 0 |
| 100 | 6 | 60,000 | 0 |
| **Total** | **24 configurations** | **79,350** | **0** |

All recorded configurations achieved 100% functional correctness. This experiment evaluates correctness as graph size and structure vary, not runtime scalability.

![Graph scalability results](complex_graphs/figures/scalability_results.png)

### Animated graph experiments

```bash
python complex_graphs/animate_scalability.py
python complex_graphs/animate_scalability.py --size 25 --families chain tree --fps 10
```

The default generates six GIFs for 10-entity graphs in `complex_graphs/figures/`. The animations replay measured decryption outcomes and group attempts into frames for larger graphs. The matrix uses green for successful authorized decryption, red for blocked unauthorized attempts, gray for pending attempts and yellow for mismatches.

| Graph family | Animation |
|---|---|
| Linear chain | ![Chain](complex_graphs/figures/chain_10.gif) |
| Binary tree | ![Tree](complex_graphs/figures/tree_10.gif) |
| Sparse DAG | ![Sparse DAG](complex_graphs/figures/sparse_dag_10.gif) |
| Dense DAG | ![Dense DAG](complex_graphs/figures/dense_dag_10.gif) |
| Cyclic graph | ![Cyclic](complex_graphs/figures/cyclic_10.gif) |
| Disconnected graph | ![Disconnected](complex_graphs/figures/disconnected_10.gif) |

## 7. Direct key distribution baseline

`comparison/direct_distribution.py` implements the straightforward approach described in Section 2 of [1]. The authority generates an independent random 32-byte symmetric key for each security class and distributes to each class the keys corresponding to its security label. A recipient retrieves the source key from its credential dictionary; an absent key raises `KeyError`.

Both schemes use Fernet and the same policy, but direct distribution uses the random symmetric key directly rather than deriving it from a modular integer with HKDF.

| Property | Direct distribution | Akl–Taylor |
|---|---|---|
| Private credential | All authorized class keys | One modular integer per class |
| Key access | Dictionary lookup | Modular exponentiation |
| Public cryptographic parameters | None counted | Modulus and exponent directory |
| Message cipher | Fernet | HKDF-SHA256 followed by Fernet |

For the diamond example:

| Class | Directly distributed keys | Akl–Taylor credentials |
|---|---|---:|
| A | A | 1 |
| B | A, B | 1 |
| C | A, C | 1 |
| D | A, B, C, D | 1 |
| **Total assignments** | **9** | **4** |

This is a 55.6% reduction in private key assignments, not necessarily in storage bytes.

## 8. Comparative evaluation

`comparison/benchmark.py` evaluates both schemes using the same graph generator and security labels. The default experiment covers six families, four sizes, three trials per configuration and two schemes, producing 144 CSV rows. Each trial regenerates cryptographic credentials but uses the same graph for a given family, size and seed. Scheme execution order alternates by trial.

### 8.1 Storage methodology

Let $m$ be the number of security classes and $L=\sum_{j\in C}|Lab(j)|$ the total number of authorized class-key assignments. Define $w(x)=\max(1,\lceil\operatorname{bitlength}(x)/8\rceil)$.

| Metric | Direct distribution | Akl–Taylor |
|---|---|---|
| Private assignments | $L$ | $m$ |
| Private bytes | $32L$ | $m\,w(M)$ |
| Public bytes | 0 | $w(M)+\sum_{i\in C}w(t_i)$ |
| Total bytes | Private + public | Private + public |

The 2048-bit modulus gives a fixed credential width of 256 bytes. These formulas measure logical raw key-material storage, counting distributed private copies and one shared public directory. They exclude Python object overhead, class identifiers, authority-side copies, policy metadata, encoding overhead and ciphertexts. They do not measure process memory or the cost of replicating public parameters to every recipient.

### 8.2 Runtime methodology

Timing uses `perf_counter_ns()` and is reported in microseconds (µs). Up to 100 authorized ordered entity pairs are sampled per trial, including possible self-access and same-class access. The CSV stores medians of the sampled operations; the plotting script takes medians across trials.

| CSV field | Measurement |
|---|---|
| `setup_us` | Authority construction and issuance of all class credentials; excludes graph preprocessing. Akl–Taylor includes RSA modulus generation. |
| `retrieval_us` | Direct dictionary lookup or Akl–Taylor modular derivation. |
| `encrypt_us` | Source key access, cipher construction and message encryption. |
| `decrypt_us` | Recipient key access, cipher construction and message decryption. |

Cipher construction includes HKDF for Akl–Taylor. These are end-to-end implementation timings, not isolated primitive timings. All ordered entity pairs are checked for functional correctness separately from the timing sample. Unlike the scalability test, this comparison does not separately test direct wrong-key attempts.

### 8.3 Run the benchmark

```bash
python comparison/benchmark.py
python comparison/visualize_comparison.py --no-show
```

For a quick experiment without overwriting the full CSV:

```bash
python comparison/benchmark.py --sizes 10 25 --trials 1 --output comparison/quick_results.csv
```

Options include `--families`, `--sizes`, `--trials`, `--samples`, `--seed` and `--output`. The benchmark writes an accompanying `.environment.txt` file. The visualization script accepts `--input` and saves two PNGs in `comparison/figures/` (regenerating them replaces the existing plots). Runtime plots use a logarithmic vertical axis.

### 8.4 Recorded correctness results

The included [comparison CSV](comparison/comparison_results.csv) records the complete default experiment, not just a pilot run.

| Entities | Checks per scheme (6 families × 3 trials) | Checks across both schemes | Mismatches |
|---:|---:|---:|---:|
| 10 | 1,800 | 3,600 | 0 |
| 25 | 11,250 | 22,500 | 0 |
| 50 | 45,000 | 90,000 | 0 |
| 100 | 180,000 | 360,000 | 0 |
| **Total** | **238,050** | **476,100** | **0** |

Both schemes achieved 100% recorded functional correctness. The [environment record](comparison/comparison_results.environment.txt) identifies Windows, Python 3.11.9, NetworkX 3.1 and cryptography 46.0.7. The results below summarize the committed CSV rather than a new benchmark run.

### 8.5 Storage results

Total raw key-material bytes, using medians across the three trials:

| Graph family | Direct (25 entities) | Akl–Taylor (25 entities) | Direct (100 entities) | Akl–Taylor (100 entities) |
|---|---:|---:|---:|---:|
| Chain | 10,400 | **6,882** | 161,600 | **30,980** |
| Tree | **3,168** | 7,007 | **18,560** | 34,723 |
| Sparse DAG | **1,984** | 7,010 | **15,488** | 34,650 |
| Dense DAG | 9,984 | **6,890** | 159,808 | **31,032** |
| Cyclic | **480** | 1,543 | 6,720 | **5,513** |
| Disconnected | **2,272** | 7,005 | **9,472** | 34,766 |

Bold indicates the lower storage cost for each size. Akl–Taylor is not always more storage-efficient despite assigning fewer private keys. The chain and dense DAG benefit from extensive reachability, while sparse and disconnected policies often favor direct distribution. Cyclic graphs have fewer security classes than entities, which affects both schemes.

![Storage comparison](comparison/figures/comparison_storage.png)

### 8.6 Runtime results

Median key-access times for 25-entity graphs (µs; median of trial medians):

| Graph family | Direct retrieval | Akl–Taylor derivation |
|---|---:|---:|
| Chain | 0.60 | 682.10 |
| Tree | 0.40 | 147.00 |
| Sparse DAG | 0.40 | 133.55 |
| Dense DAG | 0.50 | 920.55 |
| Cyclic | 0.30 | 50.40 |
| Disconnected | 0.30 | 79.20 |

Direct retrieval is faster in these configurations because it uses a dictionary lookup instead of modular exponentiation. The magnitude of the difference depends on the exponent ratios, sampled pairs, implementation and hardware. Setup, encryption and decryption measurements are also available in the CSV and plots. Sub-microsecond lookup timings are sensitive to timer and Python call overhead.

![Runtime comparison](comparison/figures/comparison_runtime.png)

## 9. Findings and limitations

### Main findings

- Graph preprocessing successfully represents indirect flows, cycles and isolated entities using partial-order security labels.
- Both key-management schemes match the expected reachability policy in all recorded comparative checks.
- Akl–Taylor requires one private credential per security class, but its larger credentials and public exponents mean fewer assignments do not automatically imply fewer bytes.
- In the recorded experiments, highly connected policies can favor Akl–Taylor storage, while policies with limited reachability can favor direct distribution.
- Direct key retrieval avoids the computational overhead of modular key derivation. The appropriate choice depends on the policy and the relative importance of storage and runtime.

### Security assumptions and scope

- The authority is trusted; private credentials must be securely provisioned and public parameters authenticated.
- The historical Akl–Taylor construction relies on modular-root hardness assumptions. A 2048-bit modulus and modern message encryption do not independently prove the security of the complete scheme.
- The GCD test verifies the collusion criterion for the basic diamond policy only. It is not an exhaustive attack simulation.
- Credentials coexist in a single process; the prototype does not establish isolation between mutually distrustful entities.
- An authorized recipient can deliberately disclose plaintext or keys. Encryption alone cannot prevent this.
- Shared symmetric keys do not establish sender identity or enforce write permissions. Fernet authentication detects invalid ciphertexts but does not identify which authorized key holder produced them.
- Synthetic graphs use one fixed default seed; repeated trials vary credentials and timing, not graph topology. Results are specific to the tested configurations and environment.
- Dynamic policy updates, revocation, real network transport and side-channel protection are not implemented.

### Relationship to the original paper

| Component | Original Akl–Taylor paper | Current prototype |
|---|---|---|
| Direct distribution | Section 2 baseline | Implemented with independent random symmetric keys |
| Prime-based assignment | Section 3.2 | Implemented with distinct class primes |
| Modulus | Product of two large primes | 2048-bit product of two large primes generated using RSA tooling |
| Key generation and derivation | Modular exponentiation | Python modular exponentiation |
| Message encryption | Historical cipher suggestions, including DES | HKDF-SHA256 and Fernet |
| Policy input | Partial order assumed | Derived automatically from directed graphs |
| Evaluation | Mathematical construction and analysis | Functional tests, storage and runtime experiments, visualizations |

### Future work

Investigate dynamic policy changes and revocation costs, isolate entity credentials, extend collusion testing to larger policies, and repeat experiments with additional graph seeds and timing trials. These are extensions rather than features of the current implementation.

## References

1. S. G. Akl and P. D. Taylor, “Cryptographic Solution to a Problem of Access Control in a Hierarchy,” *ACM Transactions on Computer Systems*, vol. 1, no. 3, pp. 239–248, 1983. Sections 2 and 3.2.
2. *Encryption for Access and Flow Control*, supplied supervisor research slides, September 2026.
3. [NetworkX documentation](https://networkx.org/documentation/stable/)
4. [Fernet documentation](https://cryptography.io/en/latest/fernet/)
5. [HKDF documentation](https://cryptography.io/en/latest/hazmat/primitives/key-derivation-functions/#hkdf)
6. [Matplotlib animation documentation](https://matplotlib.org/stable/api/animation_api.html)
7. [Pillow documentation](https://pillow.readthedocs.io/)
