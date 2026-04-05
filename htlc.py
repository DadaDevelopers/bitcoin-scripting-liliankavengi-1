"""
Bitcoin HTLC (Hashed Time-Lock Contract) Implementation
=========================================================
Atomic swap between Alice and Bob:
  - Alice can claim with secret preimage within 21 minutes
  - Bob gets a refund after 21 minutes (timelock expires)

Locking script:
  OP_IF
    OP_HASH160 <H(secret)> OP_EQUALVERIFY
    <AlicePubKey> OP_CHECKSIG
  OP_ELSE
    <locktime> OP_CHECKLOCKTIMEVERIFY OP_DROP
    <BobPubKey> OP_CHECKSIG
  OP_ENDIF

Stack ordering reference:
  Scripts push left-to-right; TOP of stack = last item pushed.
  Alice unlocking pushes: sig, pubkey, preimage, OP_1
  Stack on entry to locking:  bottom → sig | pubkey | preimage | 1 ← top
  Bob unlocking pushes:       sig, pubkey, OP_0
  Stack on entry to locking:  bottom → sig | pubkey | 0 ← top
"""

import hashlib
import time
import json
import struct
import os

# Crypto helpers

def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()

def hash160(data: bytes) -> bytes:
    """RIPEMD160(SHA256(data)) — standard Bitcoin hash used in addresses."""
    return hashlib.new("ripemd160", sha256(data)).digest()

# Script building helpers

def encode_script_number(n: int) -> bytes:
    """Encode an integer as a Bitcoin Script minimally-encoded little-endian number."""
    if n == 0:
        return b""
    negative = n < 0
    absval = abs(n)
    result = []
    while absval > 0:
        result.append(absval & 0xFF)
        absval >>= 8
    if result[-1] & 0x80:
        result.append(0x80 if negative else 0x00)
    elif negative:
        result[-1] |= 0x80
    return bytes(result)

def push_data(data: bytes) -> bytes:
    """Return the minimal push opcode + data for a byte string."""
    n = len(data)
    if n == 0:
        return b"\x00"  # OP_0
    if n <= 75:
        return bytes([n]) + data
    if n <= 255:
        return b"\x4c" + bytes([n]) + data   # OP_PUSHDATA1
    if n <= 65535:
        return b"\x4d" + struct.pack("<H", n) + data  # OP_PUSHDATA2
    raise ValueError("Data too large to push")

# Opcode constants

OP_0            = b"\x00"
OP_IF           = b"\x63"
OP_ELSE         = b"\x67"
OP_ENDIF        = b"\x68"
OP_DROP         = b"\x75"
OP_EQUALVERIFY  = b"\x88"
OP_HASH160      = b"\xa9"
OP_CHECKSIG     = b"\xac"
OP_CHECKLOCKTIMEVERIFY = b"\xb1"   # CLTV (BIP 65)
OP_1            = b"\x51"          # pushes the number 1 (OP_TRUE)

# HTLC locking script builder

def build_htlc_locking_script(
    secret_hash: bytes,      # 20 bytes: HASH160 of the preimage
    alice_pubkey: bytes,     # 33 bytes: Alice's compressed public key
    bob_pubkey: bytes,       # 33 bytes: Bob's compressed public key
    locktime: int,           # absolute Unix timestamp (or block height)
) -> bytes:
    """
    Build the HTLC output (locking) script.

    OP_IF
      OP_HASH160 <secret_hash> OP_EQUALVERIFY <alice_pubkey> OP_CHECKSIG
    OP_ELSE
      <locktime> OP_CHECKLOCKTIMEVERIFY OP_DROP <bob_pubkey> OP_CHECKSIG
    OP_ENDIF
    """
    locktime_bytes = encode_script_number(locktime)

    return (
        OP_IF
        + OP_HASH160
        + push_data(secret_hash)
        + OP_EQUALVERIFY
        + push_data(alice_pubkey)
        + OP_CHECKSIG
        + OP_ELSE
        + push_data(locktime_bytes)
        + OP_CHECKLOCKTIMEVERIFY
        + OP_DROP
        + push_data(bob_pubkey)
        + OP_CHECKSIG
        + OP_ENDIF
    )

# Unlocking (claiming) scripts

def build_alice_claim_script(
    signature: bytes,   # Alice's DER-encoded signature + SIGHASH byte
    pubkey: bytes,      # Alice's compressed public key
    preimage: bytes,    # The secret value whose HASH160 was committed
) -> bytes:
    """
    Alice's unlocking script (scriptSig) to claim funds via the IF branch.

    Push order: sig, pubkey, preimage, OP_1
    Resulting stack (bottom→top): sig | pubkey | preimage | 1

    Script execution:
      OP_IF  pops 1 (truthy) → enters IF branch
        Stack: sig | pubkey | preimage
      OP_HASH160 pops preimage → computes H(preimage)
        Stack: sig | pubkey | H(preimage)
      push <secret_hash>
        Stack: sig | pubkey | H(preimage) | secret_hash
      OP_EQUALVERIFY  pops top two, checks H(preimage)==secret_hash
        Stack: sig | pubkey
      push <alice_pubkey>  (already on stack from unlock push)
        (consumed by) OP_CHECKSIG verifies sig against pubkey
        Stack: TRUE
    """
    return (
        push_data(signature)
        + push_data(pubkey)
        + push_data(preimage)
        + OP_1
    )


def build_bob_refund_script(
    signature: bytes,   # Bob's DER-encoded signature + SIGHASH byte
    pubkey: bytes,      # Bob's compressed public key
) -> bytes:
    """
    Bob's unlocking script (scriptSig) to reclaim funds via the ELSE branch.

    Push order: sig, pubkey, OP_0
    Resulting stack (bottom→top): sig | pubkey | 0

    Script execution:
      OP_IF  pops 0 (falsy) → skips to ELSE branch
        Stack: sig | pubkey
      push <locktime>  (already encoded in locking script)
      OP_CHECKLOCKTIMEVERIFY  verifies tx.nLockTime >= locktime
      OP_DROP  pops the locktime number
        Stack: sig | pubkey
      OP_CHECKSIG verifies sig against pubkey
        Stack: TRUE
    """
    return (
        push_data(signature)
        + push_data(pubkey)
        + OP_0
    )

# Minimal Bitcoin Script interpreter

class ScriptError(Exception):
    pass


class StackMachine:
    """
    Minimal Bitcoin Script interpreter covering HTLC opcodes.
    Signature verification is simulated via the sig_valid flag
    (real verification requires the full transaction context).
    """

    def __init__(self, sig_valid: bool = True, current_time: int = 0):
        self.stack: list[bytes] = []
        self.sig_valid = sig_valid
        self.current_time = current_time

    def _pop(self) -> bytes:
        if not self.stack:
            raise ScriptError("Stack underflow")
        return self.stack.pop()

    @staticmethod
    def _castbool(val: bytes) -> bool:
        """Bitcoin's truthiness: empty or negative-zero = False."""
        if not val:
            return False
        for i, b in enumerate(val):
            if b != 0:
                if i == len(val) - 1 and b == 0x80:
                    return False  # negative zero
                return True
        return False

    def execute(self, script: bytes) -> bool:
        pos = 0
        if_stack: list[bool] = []

        def active() -> bool:
            return all(if_stack) if if_stack else True

        while pos < len(script):
            opcode = script[pos]
            pos += 1

            # ---- Data push ----
            if 0x01 <= opcode <= 0x4b:
                data = script[pos: pos + opcode]; pos += opcode
                if active():
                    self.stack.append(data)
                continue

            if opcode == 0x4c:          # OP_PUSHDATA1
                n = script[pos]; pos += 1
                data = script[pos: pos + n]; pos += n
                if active():
                    self.stack.append(data)
                continue

            # ---- Numeric pushes ----
            if opcode == 0x00:          # OP_0 / OP_FALSE
                if active():
                    self.stack.append(b"")
                continue

            if opcode == 0x51:          # OP_1 / OP_TRUE
                if active():
                    self.stack.append(b"\x01")
                continue

            # ---- Control flow ----
            if opcode == 0x63:          # OP_IF
                if active():
                    cond = self._castbool(self._pop())
                    if_stack.append(cond)
                else:
                    if_stack.append(False)
                continue

            if opcode == 0x67:          # OP_ELSE
                if if_stack:
                    if_stack[-1] = not if_stack[-1]
                continue

            if opcode == 0x68:          # OP_ENDIF
                if if_stack:
                    if_stack.pop()
                continue

            if not active():
                continue

            # ---- Stack manipulation ----
            if opcode == 0x75:          # OP_DROP
                self._pop()

            # ---- Crypto ----
            elif opcode == 0xa9:        # OP_HASH160
                self.stack.append(hash160(self._pop()))

            elif opcode == 0x88:        # OP_EQUALVERIFY
                a = self._pop()
                b = self._pop()
                if a != b:
                    raise ScriptError(
                        f"OP_EQUALVERIFY: {a.hex()} != {b.hex()}"
                    )

            elif opcode == 0xac:        # OP_CHECKSIG
                _pubkey = self._pop()
                _sig    = self._pop()
                self.stack.append(b"\x01" if self.sig_valid else b"")

            # ---- Timelock ----
            elif opcode == 0xb1:        # OP_CHECKLOCKTIMEVERIFY
                top = self.stack[-1]    # peek — CLTV does NOT pop
                n = int.from_bytes(top, "little") if top else 0
                if self.current_time < n:
                    raise ScriptError(
                        f"CLTV: current_time {self.current_time} < locktime {n}"
                    )

            else:
                raise ScriptError(f"Unknown opcode 0x{opcode:02x} at pos {pos-1}")

        return bool(self.stack) and self._castbool(self.stack[-1])

# Test runner

def run_tests():
    print("=" * 60)
    print("HTLC SCRIPT TEST SUITE")
    print("=" * 60)

    # Simulated key material
    alice_priv  = os.urandom(32)
    alice_pubkey = b"\x02" + sha256(alice_priv)   # fake 33-byte compressed key

    bob_priv    = os.urandom(32)
    bob_pubkey  = b"\x02" + sha256(bob_priv)

    # Secret
    preimage    = b"atomic_swap_secret_12345"
    secret_hash = hash160(preimage)

    # Timing
    now       = int(time.time())
    locktime  = now + 21 * 60    # 21 minutes

    print(f"\nSecret preimage : {preimage.decode()!r}")
    print(f"HASH160(secret) : {secret_hash.hex()}")
    print(f"Alice pubkey    : {alice_pubkey.hex()}")
    print(f"Bob pubkey      : {bob_pubkey.hex()}")
    print(f"Current time    : {now}  (Unix)")
    print(f"Locktime (CLTV) : {locktime}  (+21 min)")

    # Build locking script
    locking = build_htlc_locking_script(secret_hash, alice_pubkey, bob_pubkey, locktime)
    print(f"\nLocking script ({len(locking)} bytes):")
    print(f"  {locking.hex()}")

    # Dummy signatures (real signing needs the full tx sighash)
    alice_sig = b"\x30" + os.urandom(70) + b"\x01"
    bob_sig   = b"\x30" + os.urandom(70) + b"\x01"

    results = {}

    # Test 1: Alice valid claim (correct preimage + valid sig, before expiry)

    print("\n" + "-" * 50)
    print("Test 1: Alice claims — valid preimage + valid sig (before expiry)")
    alice_unlock = build_alice_claim_script(alice_sig, alice_pubkey, preimage)
    print(f"  Unlocking script ({len(alice_unlock)} bytes): {alice_unlock.hex()}")
    vm = StackMachine(sig_valid=True, current_time=now)
    ok = vm.execute(alice_unlock + locking)
    results["test_1_alice_valid_claim"] = "PASS" if ok else "FAIL"
    print(f"  Result: {'PASS ✓' if ok else 'FAIL ✗'}")

    # Test 2: Alice wrong preimage

    print("\n" + "-" * 50)
    print("Test 2: Alice claims — WRONG preimage")
    wrong_unlock = build_alice_claim_script(alice_sig, alice_pubkey, b"wrong_value")
    vm2 = StackMachine(sig_valid=True, current_time=now)
    try:
        vm2.execute(wrong_unlock + locking)
        results["test_2_alice_wrong_preimage"] = "FAIL"
        print("  Result: FAIL ✗ (should have raised ScriptError)")
    except ScriptError as e:
        results["test_2_alice_wrong_preimage"] = "PASS"
        print(f"  Result: PASS ✓  (correctly rejected — {e})")

   
    # Test 3: Alice valid preimage, bad signature
   
    print("\n" + "-" * 50)
    print("Test 3: Alice claims — correct preimage, INVALID signature")
    vm3 = StackMachine(sig_valid=False, current_time=now)
    ok3 = vm3.execute(alice_unlock + locking)
    results["test_3_alice_bad_sig"] = "PASS" if not ok3 else "FAIL"
    print(f"  Result: {'PASS ✓' if not ok3 else 'FAIL ✗'}  (stack top: FALSE)")

 
    # Test 4: Bob refund AFTER timelock

    print("\n" + "-" * 50)
    print("Test 4: Bob refund — AFTER timelock expires")
    bob_unlock = build_bob_refund_script(bob_sig, bob_pubkey)
    print(f"  Unlocking script ({len(bob_unlock)} bytes): {bob_unlock.hex()}")
    vm4 = StackMachine(sig_valid=True, current_time=locktime + 1)
    ok4 = vm4.execute(bob_unlock + locking)
    results["test_4_bob_after_expiry"] = "PASS" if ok4 else "FAIL"
    print(f"  Result: {'PASS ✓' if ok4 else 'FAIL ✗'}")

    # Test 5: Bob refund BEFORE timelock

    print("\n" + "-" * 50)
    print("Test 5: Bob refund — BEFORE timelock expires")
    vm5 = StackMachine(sig_valid=True, current_time=now)
    try:
        vm5.execute(bob_unlock + locking)
        results["test_5_bob_before_expiry"] = "FAIL"
        print("  Result: FAIL ✗ (should have raised CLTV error)")
    except ScriptError as e:
        results["test_5_bob_before_expiry"] = "PASS"
        print(f"  Result: PASS ✓  (correctly rejected — {e})")

    # Summary & JSON

    print("\n" + "=" * 60)
    all_pass = all(v == "PASS" for v in results.values())
    print(f"ALL TESTS {'PASSED ✓' if all_pass else 'SOME FAILED ✗'}")
    print("=" * 60)

    output = {
        "htlc_parameters": {
            "secret_preimage": preimage.decode(),
            "secret_hash_hex": secret_hash.hex(),
            "locktime_unix": locktime,
            "locktime_human": "21 minutes from test execution",
            "alice_pubkey": alice_pubkey.hex(),
            "bob_pubkey": bob_pubkey.hex(),
        },
        "locking_script": {
            "hex": locking.hex(),
            "length_bytes": len(locking),
            "description": (
                "OP_IF  OP_HASH160 <H(secret)> OP_EQUALVERIFY <AliceKey> OP_CHECKSIG  "
                "OP_ELSE  <locktime> OP_CLTV OP_DROP <BobKey> OP_CHECKSIG  OP_ENDIF"
            ),
        },
        "alice_claim_script": {
            "hex": alice_unlock.hex(),
            "length_bytes": len(alice_unlock),
            "stack_bottom_to_top": ["<alice_sig>", "<alice_pubkey>", "<preimage>", "OP_1"],
        },
        "bob_refund_script": {
            "hex": bob_unlock.hex(),
            "length_bytes": len(bob_unlock),
            "stack_bottom_to_top": ["<bob_sig>", "<bob_pubkey>", "OP_0"],
        },
        "test_results": results,
    }

    print("\nJSON Output:")
    print(json.dumps(output, indent=2))
    return output


if __name__ == "__main__":
    run_tests()
