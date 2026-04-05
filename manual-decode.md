# Assignment A — Bitcoin Script Manual Decode

## The Script

```
OP_DUP OP_HASH160 <PubKeyHash> OP_EQUALVERIFY OP_CHECKSIG
```

This is the standard **P2PKH (Pay-to-Public-Key-Hash)** locking script used in the vast majority of Bitcoin transactions.

---

## Task 1 — Opcode Breakdown

| # | Opcode | Hex | Purpose |
|---|--------|-----|---------|
| 1 | `OP_DUP` | `0x76` | Duplicates the top stack item — copies the public key so it can be used twice (once for hashing, once for signature verification) |
| 2 | `OP_HASH160` | `0xa9` | Pops the top item and pushes `RIPEMD160(SHA256(item))` — a 20-byte digest. This is how a Bitcoin address is derived from a public key |
| 3 | `<PubKeyHash>` | data push | A 20-byte data push from the locking script — the hash the sender committed to when locking the funds. This is the recipient's Bitcoin address |
| 4 | `OP_EQUALVERIFY` | `0x88` | Pops the top two items and compares them. If they are **not equal**, script execution aborts immediately with failure. If equal, execution continues |
| 5 | `OP_CHECKSIG` | `0xac` | Pops the public key and signature, verifies the ECDSA signature against the transaction's sighash. Pushes `TRUE` (1) if valid, `FALSE` (empty) if not |

---

## Task 2 — Data Flow Diagram

### Full Script Execution (scriptSig + scriptPubKey)

The spender provides a **scriptSig** that gets prepended to the locking **scriptPubKey**. The combined script executes left to right on a stack.

```
scriptSig (provided by spender):
  <Signature> <PubKey>

scriptPubKey (from the UTXO being spent):
  OP_DUP  OP_HASH160  <PubKeyHash>  OP_EQUALVERIFY  OP_CHECKSIG
```

### Stack State After Each Step

```
START
Stack: []

─────────────────────────────────────────────────
Step 1 — Push <Signature>
Stack: [ <Sig> ]

─────────────────────────────────────────────────
Step 2 — Push <PubKey>
Stack: [ <Sig> | <PubKey> ]
                    ↑ top

─────────────────────────────────────────────────
Step 3 — OP_DUP
Duplicates the top item (<PubKey>)
Stack: [ <Sig> | <PubKey> | <PubKey copy> ]
                                  ↑ top

─────────────────────────────────────────────────
Step 4 — OP_HASH160
Pops <PubKey copy>, pushes RIPEMD160(SHA256(PubKey))
Stack: [ <Sig> | <PubKey> | H(PubKey) ]
                               ↑ top

─────────────────────────────────────────────────
Step 5 — Push <PubKeyHash>  (from locking script)
Stack: [ <Sig> | <PubKey> | H(PubKey) | <PubKeyHash> ]
                                              ↑ top

─────────────────────────────────────────────────
Step 6 — OP_EQUALVERIFY
Pops top two items, compares H(PubKey) == PubKeyHash
  ✓ Equal   → continue (both items removed)
  ✗ Not equal → SCRIPT ABORTS

Stack (if equal): [ <Sig> | <PubKey> ]
                               ↑ top

─────────────────────────────────────────────────
Step 7 — OP_CHECKSIG
Pops <PubKey> and <Sig>, verifies ECDSA signature
  ✓ Valid sig   → pushes TRUE (1)
  ✗ Invalid sig → pushes FALSE (empty)

Stack: [ TRUE ]  or  [ FALSE ]
```

### Visual Flow

```
Spender Input                   Locking Script
─────────────                   ──────────────
<Signature>  ──→ stack
<PubKey>     ──→ stack
                                OP_DUP        → copies PubKey
                                OP_HASH160    → hashes the copy
                                <PubKeyHash>  → pushes expected hash
                                OP_EQUALVERIFY→ checks match (gate)
                                OP_CHECKSIG   → verifies signature
                                                     │
                              ┌──────────────────────┤
                              ▼                      ▼
                           TRUE                   FALSE
                        (tx valid)             (tx rejected)
```

---

## Task 3 — What Happens if Signature Verification Fails

There are two possible failure points:

### Failure at OP_EQUALVERIFY
If the spender provides a public key that does **not** hash to the committed `<PubKeyHash>`:
- `OP_EQUALVERIFY` pops both hash values, detects a mismatch
- Script execution **terminates immediately** — `OP_CHECKSIG` is never reached
- The transaction input is marked **invalid**
- The transaction is rejected by all Bitcoin nodes
- It will not enter the mempool and will never be mined

### Failure at OP_CHECKSIG
If the public key matches but the signature is invalid (wrong key, tampered tx, replay):
- `OP_CHECKSIG` pushes an empty byte array (`FALSE`) onto the stack
- Script execution completes, but the top-of-stack is falsy
- The transaction input is marked **invalid**
- The transaction is rejected — funds do not move

**In both cases:** the UTXO remains unspent. No funds are transferred. The sender receives no error message — nodes simply do not relay or mine the transaction.

---

## Task 4 — Security Benefits of Hash Verification

### 1. Public key privacy until spend time
The locking script only commits to a **20-byte hash** of the public key, not the key itself. Until the funds are spent, nobody watching the blockchain can see the actual public key. This matters because:
- ECDSA security depends on the difficulty of deriving a private key from a public key
- Hiding the public key adds a second layer — an attacker must first find the preimage of a hash before they can even attempt to attack the elliptic curve key
- This provides a degree of **post-quantum resistance** for unspent outputs

### 2. Address commitment
`OP_EQUALVERIFY` acts as a cryptographic gate. The spender must produce a public key that hashes to the exact value the sender locked funds to. This means:
- You cannot substitute a different key and claim someone else's funds
- Even if two public keys somehow produced valid signatures (impossible in practice), only the one matching the hash would pass

### 3. Smaller on-chain footprint
HASH160 reduces any 33-byte or 65-byte public key down to 20 bytes. This keeps locking scripts compact — important since script size directly affects transaction fees.

### 4. Defense in depth
Even if ECDSA were broken tomorrow, an attacker would still need to:
1. Invert HASH160 (break SHA-256 + RIPEMD-160) to find the public key
2. Then derive the private key from the public key

Two independent cryptographic problems must both be solved to steal funds from an unspent P2PKH output.
