# Encryption-Based Enforcement of a Partial-Order Model for Data Flow Security

Honours Computer Science research project | Python prototype

## Overview

This project investigates how encryption can enforce permitted information flows independently of the underlying communication network. It combines a graph-based data-flow security model with the hierarchical key-assignment scheme proposed by Selim G. Akl and Peter D. Taylor (1983).

The objective is to allow each security class to hold one private credential and derive the keys of all classes whose information it is permitted to access. Unauthorized recipients may obtain the same ciphertext but should not be able to recover its plaintext using their assigned credentials, under the construction's security assumptions.

This is an educational research prototype, not a production security system.

## Getting started

Requirements: Python 3.10 or later. All dependencies (NetworkX, cryptography, Matplotlib and Pillow) are installed through `requirements.txt`.

From the directory containing `main.py`, optionally create a virtual environment:

```bash
python -m venv .venv
```

Activate it using `.venv\Scripts\Activate.ps1` in Windows PowerShell or `source .venv/bin/activate` on macOS/Linux. Then run:

```bash
python -m pip install -r requirements.txt
python main.py
python -m unittest -v
```

## Project structure

| File | Responsibility |
| --- | --- |
| `policy.py` | Builds a directed graph, collapses strongly connected components and computes security labels. |
| `akl_taylor.py` | Assigns class primes, calculates public exponents, generates credentials and derives authorized keys. |
| `encryption.py` | Converts integer secrets to symmetric keys using HKDF-SHA256 and encrypts/decrypts messages with Fernet. |
| `main.py` | Demonstrates unrestricted ciphertext delivery and authorized/unauthorized decryption attempts. |
| `test_scheme.py` | Automated tests for reachability, collusion criterion, cycles, wrong keys and tampering. |
| `visualize_tests.py` | Runs tests and generates a static graph, decryption matrix and test summary. |
| `animate_tests.py` | Animates the encryption, transmission and decryption attempts. |
| `test_results.png` | Generated static test visualization. |
| `test_animation.gif` | Generated animated test visualization. |
| `requirements.txt` | Core and visualization dependencies. |

## 1. Data-flow model

A directed edge `A -> B` means information originating at A is permitted to reach B. Reachability includes indirect paths and self-access. Mutually reachable entities are grouped into a single equivalence class using strongly connected components. The resulting condensation graph is acyclic; its reflexive reachability relation is a partial order.

Each class receives a label containing itself and all its ancestor classes. A flow from x to y is authorized exactly when:

$$Lab(x) \subseteq Lab(y)$$

The policy graph describes authorized information flows, not physical network connectivity. The demonstration deliberately makes every ciphertext available to every entity.

## 2. Akl–Taylor key assignment

The implementation follows Section 3.2, equations (1) and (2), of the original paper.

**Public exponent assignment.** Assign a distinct prime $p_c$ to each equivalence class. For class i, multiply the primes of all classes outside its label:

$$t_i = \prod_{c \notin Lab(i)} p_c$$

An empty product equals 1. Consequently, class j is authorized to read class i precisely when $t_j$ divides $t_i$.

**Private credential generation.** A trusted authority generates a composite modulus $M=pq$ using two large primes and selects a random invertible master secret $K_0$. Each class receives:

$$K_i = K_0^{t_i} \bmod M$$

The modulus and exponents are public; the class credentials are private. The implementation uses the RSA library to generate a 2048-bit composite modulus, not to encrypt messages.

**Authorized derivation.** A recipient j derives the key of source i using:

$$K_i = K_j^{t_i/t_j} \bmod M$$

This works when the quotient is an integer, because raising a power to another power multiplies the exponents. Python's three-argument `pow()` performs the modular exponentiation efficiently. When divisibility fails, the ordinary derivation formula does not apply. Security relies on the difficulty of unauthorized modular-root computations, not on the Python divisibility check alone.

## 3. Message encryption

The derived integer is converted into a 32-byte symmetric key using HKDF-SHA256. Fernet provides authenticated encryption of the message. HKDF and Fernet are modern implementation choices rather than the original paper's proposed message ciphers.

```mermaid
flowchart TD
    A[Directed policy graph] --> B[Equivalence classes and labels]
    B --> C[Public exponents and private credentials]
    C --> D[Encrypt source message]
    D --> E[Deliver ciphertext to all entities]
    E --> F[Recipient derives source key]
    F --> G[Authenticated decryption]
```

## 4. Example network

```mermaid
flowchart BT
    A --> B
    A --> C
    B --> D
    C --> D
```

| Class | Assigned prime | Security label | Public exponent |
| --- | ---: | --- | ---: |
| A | 2 | {A} | 105 |
| B | 3 | {A, B} | 35 |
| C | 5 | {A, C} | 21 |
| D | 7 | {A, B, C, D} | 1 |

For example, B can derive A's key because 105 / 35 = 3, so $K_A=K_B^3 \bmod M$. C cannot use the ordinary formula to derive B's key because 35 / 21 is not an integer.

Expected decryption outcomes (rows are sources, columns are recipients):

| Source | A | B | C | D |
| --- | --- | --- | --- | --- |
| A | Yes | Yes | Yes | Yes |
| B | No | Yes | No | Yes |
| C | No | No | Yes | Yes |
| D | No | No | No | Yes |

There are 9 permitted and 7 prohibited source-recipient pairs, including self-access. The demonstration also tries decrypting B's ciphertext directly with C's own key, bypassing the derivation check; Fernet rejects the wrong key.

To try another network, edit `nodes` and `edges` in `main.py`. For example, adding both `('A', 'B')` and `('B', 'A')` places A and B in the same equivalence class. Use unique string entity names and ensure all edge endpoints are listed in `nodes`.

## 5. Testing and evaluation

| Test | What it verifies |
| --- | --- |
| `test_pairs` | All 16 pairs agree with graph reachability; authorized keys match authority-generated keys; unauthorized direct wrong-key attempts fail. |
| `test_collusion` | For each target, the GCD of all unauthorized classes' exponents does not divide the target exponent. |
| `test_cycles` | Mutually reachable entities share a class; indirect access and isolated entities are handled correctly. |
| `test_tampering` | A truncated ciphertext is rejected. |

All four tests passed when the README was revised. These are functional tests, not a proof of cryptographic security.

### Test visualizations

Both visualization scripts use actual encryption/decryption attempts and run the existing automated tests. They simulate ciphertext delivery rather than real network transport.

**Static visualization**

```bash
python visualize_tests.py
```

The script displays the policy graph, source-recipient decryption matrix and automated test summary, and saves `test_results.png`.

![Static test results](test_results.png)

**Animated visualization**

```bash
python animate_tests.py
```

The animation highlights each source-recipient pair, illustrates ciphertext transmission, shows the exponent ratio used for key derivation, and progressively fills the decryption matrix. It saves `test_animation.gif` and opens a visualization window.

To generate the GIF without opening a window, or choose a different output filename:

```bash
python animate_tests.py --no-show
python animate_tests.py --no-show --output custom_animation.gif
```

![Animated test results](test_animation.gif)

For the default diamond network, the expected results are nine authorized decryptions and seven blocked attempts. The visualizations illustrate functional correctness, not a formal security proof. The animation replays test outcomes; its timing is illustrative, not a performance benchmark.

### Comparison with direct key distribution

| Class | Direct distribution | Akl–Taylor |
| --- | ---: | ---: |
| A | 1 | 1 |
| B | 2 | 1 |
| C | 2 | 1 |
| D | 4 | 1 |
| Total initial private key assignments | 9 | 4 |

The example reduces initial private key assignments by 55.6%. This is a key-count comparison, not a measured reduction in bytes. The Akl–Taylor credentials are larger than typical symmetric keys, and the public exponent directory also consumes storage. Direct distribution is a comparison baseline, not a separate implementation included in this repository.

Suggested further experiments: vary graph size and structure, measure credential and public-parameter storage in bytes, measure setup and derivation times, and investigate reconfiguration costs. These experiments are not yet implemented.

## 6. Security assumptions and limitations

- The central authority is trusted, and private credentials must be provisioned securely.
- The historical scheme relies on modular-root hardness assumptions; using a 2048-bit modulus and modern message encryption does not by itself establish security of the complete construction.
- The prime assignment is designed to resist unauthorized collusion under the paper's GCD criterion. The tests verify that criterion, not every possible attack.
- All credentials coexist in one simulation process. Real deployment requires isolated credentials and authenticated public parameters.
- An authorized entity can deliberately disclose its keys or plaintext. Encryption alone cannot prevent this.
- Shared symmetric keys do not establish sender identity or enforce write permissions.
- Revocation, dynamic policy updates, real network transport and side-channel protection are outside the current implementation.
- Public exponents grow as the number of classes increases, creating a storage/computation trade-off.

### Table 1: Comparison of the Akl–Taylor Paper and Current Implementation

| Component | Akl–Taylor Paper | Current Implementation |
|---|---|---|
| Prime assignment | Distinct primes | Distinct primes |
| Modulus | Product of two large primes | 2048-bit composite modulus |
| Master key | Randomly selected | Cryptographically generated |
| Key generation | Modular exponentiation | Modular exponentiation |
| Key derivation | Modular exponentiation | Modular exponentiation |
| Symmetric key conversion | Hashing or other conversion | HKDF-SHA256 |
| Message encryption | DES or modular exponentiation cipher | Fernet |
| Message authentication | Not explicitly provided by the suggested ciphers | Provided by Fernet |
| Graph preprocessing | Partial order assumed | Automatically generated |
| Visualization | None | Static and animated |

## References

1. S. G. Akl and P. D. Taylor, “Cryptographic Solution to a Problem of Access Control in a Hierarchy,” *ACM Transactions on Computer Systems*, vol. 1, no. 3, pp. 239–248, 1983. Section 3.2 and Appendix A.
2. *Encryption for Access and Flow Control*, supplied supervisor research slides, September 2026.
3. [NetworkX documentation](https://networkx.org/documentation/stable/)
4. [Fernet documentation](https://cryptography.io/en/latest/fernet/)
5. [HKDF documentation](https://cryptography.io/en/latest/hazmat/primitives/key-derivation-functions/#hkdf)
6. [Matplotlib animation documentation](https://matplotlib.org/stable/api/animation_api.html)
7. [Pillow documentation](https://pillow.readthedocs.io/)
