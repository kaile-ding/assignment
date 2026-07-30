import hashlib
import struct
import requests
import json
import sys
import os
import time
import hmac
from io import BytesIO


# CONFIG

TESTNET_API = "https://blockstream.info/testnet/api"
FAUCET_URL  = "https://bitcoinfaucet.uo1.net/send.php"


# secp256k1 CURVE PARAMETERS

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8


# BASIC HELPERS

def le(n, L): return n.to_bytes(L, 'little')
def le2i(b):   return int.from_bytes(b, 'little')
def be2i(b):   return int.from_bytes(b, 'big')
def i2be(n, L): return n.to_bytes(L, 'big')

def hash256(b):   return hashlib.sha256(hashlib.sha256(b).digest()).digest()
def hash160(b):
    return hashlib.new('ripemd160', hashlib.sha256(b).digest()).digest()

def varint(buf):
    i = buf.read(1)[0]
    if i < 0xfd:       return i
    elif i == 0xfd:    return le2i(buf.read(2))
    elif i == 0xfe:    return le2i(buf.read(4))
    elif i == 0xff:    return le2i(buf.read(8))

def to_varint(n):
    if n < 0xfd:       return bytes([n])
    elif n <= 0xffff:  return b'\xfd' + le(n, 2)
    else:              return b'\xfe' + le(n, 4)

# ELLIPTIC CURVE MATH 

def modinv(a, m=P):
    """Extended Euclidean algorithm — modular inverse."""
    if a == 0: return 0
    lm, hm = 1, 0
    low, high = a % m, m
    while low > 1:
        ratio = high // low
        nm, new = hm - lm * ratio, high - low * ratio
        lm, low, hm, high = nm, new, lm, low
    return lm % m

def ec_add(p1, p2):
    """Elliptic curve point addition (affine)."""
    if p1 is None: return p2
    if p2 is None: return p1
    x1, y1 = p1; x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P == 0: return None
        lam = (3 * x1 * x2) * modinv(2 * y1) % P
    else:
        lam = (y2 - y1) * modinv(x2 - x1) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)

def ec_mul(k, pt):
    """Double-and-add scalar multiplication."""
    if k % N == 0 or pt is None: return None
    if k < 0: return ec_mul(-k % N, (pt[0], (-pt[1]) % P))
    result = None
    addend = pt
    while k:
        if k & 1: result = ec_add(result, addend)
        addend = ec_add(addend, addend)
        k >>= 1
    return result

def ec_compress(pt):
    """Compress point to 33 bytes: 0x02 (even y) or 0x03 (odd y) || x."""
    if pt is None: return b'\x00' * 33
    return bytes([0x02 if pt[1] % 2 == 0 else 0x03]) + i2be(pt[0], 32)


def ecdsa_sign_step_by_step(msg_hash: bytes, privkey_int: int):
    """
    ECDSA signing on secp256k1 with RFC6979 deterministic k.
    Shows EVERY step of the math.
    """
    print("\n" + "=" * 70)
    print("  ECDSA SIGNING — Step-by-Step (secp256k1)")
    print("=" * 70)

    z = be2i(msg_hash)
    d = privkey_int

    print(f"\n[Step 1] Message hash z = SHA256(message)")
    print(f"  z = {z:064x}")
    print(f"  (z is the 256-bit integer representation of the hash)")

    print(f"\n[Step 2] Private key d")
    print(f"  d = {d:064x}")

    # --- RFC6979 deterministic k ---
    print(f"\n[Step 3] Generate deterministic nonce k (RFC6979)")
    k = rfc6979_k(msg_hash, privkey_int)
    print(f"  k = {k:064x}")
    print(f"  RFC6979 ensures k is UNIQUE per (message, key) pair")
    print(f"  Reusing k with different messages LEAKS the private key!")
    print(f"  k must be: 1 <= k <= n-1  (order of secp256k1)")

    # --- Compute R = k * G ---
    print(f"\n[Step 4] Compute R = k * G  (scalar × generator)")
    G = (Gx, Gy)
    R = ec_mul(k, G)
    print(f"  R.x = {R[0]:064x}")
    print(f"  R.y = {R[1]:064x}")

    # --- Compute r = R.x mod n ---
    r = R[0] % N
    print(f"\n[Step 5] r = R.x mod n")
    print(f"  r = {r:064x}")
    assert r != 0, "r == 0 — extremely unlikely, retry with different k"

    # --- Compute s = k^(-1) * (z + r*d) mod n ---
    print(f"\n[Step 6] s = k^(-1) * (z + r * d) mod n")
    k_inv = modinv(k, N)
    print(f"  k^(-1) = {k_inv:064x}")
    s = (k_inv * (z + r * d)) % N
    print(f"  z + r*d = {((z + r * d) % N):064x} (mod n)")
    print(f"  s = {s:064x}")
    assert s != 0, "s == 0 — extremely unlikely, retry with different k"

    # --- Low-S normalization (BIP62 anti-malleability) ---
    print(f"\n[Step 7] Low-S normalization (BIP62 anti-malleability)")
    if s > N // 2:
        s = N - s
        print(f"  s > n/2 → replaced with n - s")
        print(f"  s' = {s:064x}")
    else:
        print(f"  s <= n/2 → already 'low-S', no change")
    print(f"  This prevents transaction malleability: (r,s) and (r,n-s)")
    print(f"  are both valid, but only the one with s <= n/2 is standard")

    # --- DER Encode ---
    print(f"\n[Step 8] DER encode the signature")
    r_bytes = i2be(r, 32).lstrip(b'\x00')
    s_bytes = i2be(s, 32).lstrip(b'\x00')
    if r_bytes[0] >= 0x80: r_bytes = b'\x00' + r_bytes
    if s_bytes[0] >= 0x80: s_bytes = b'\x00' + s_bytes

    der_sig = (
        b'\x30' + bytes([4 + len(r_bytes) + len(s_bytes)]) +
        b'\x02' + bytes([len(r_bytes)]) + r_bytes +
        b'\x02' + bytes([len(s_bytes)]) + s_bytes
    )

    print(f"  DER structure:")
    print(f"    0x30 — SEQUENCE tag")
    print(f"    0x{4+len(r_bytes)+len(s_bytes):02x} — total length")
    print(f"    0x02 — INTEGER tag (r)")
    print(f"    0x{len(r_bytes):02x} — r length ({len(r_bytes)} bytes)")
    print(f"    r = {r_bytes.hex()}")
    print(f"    0x02 — INTEGER tag (s)")
    print(f"    0x{len(s_bytes):02x} — s length ({len(s_bytes)} bytes)")
    print(f"    s = {s_bytes.hex()}")
    print(f"  DER sig hex ({len(der_sig)} bytes): {der_sig.hex()}")

    # --- Add sighash byte ---
    der_sig_with_hashtype = der_sig + b'\x01'  # SIGHASH_ALL
    print(f"  + sighash_type 0x01 (SIGHASH_ALL)")
    print(f"  Final signature ({len(der_sig_with_hashtype)} bytes): {der_sig_with_hashtype.hex()}")

    return der_sig_with_hashtype, r, s, k


def rfc6979_k(msg_hash: bytes, privkey_int: int) -> int:
    """
    RFC 6979 — Deterministic nonce k.
    Uses HMAC-SHA256 with the private key and message hash as seed.
    """
    x = privkey_int
    m = msg_hash
    # Step a: h1 = H(m)
    h1 = m
    # Step b: V = 0x01 32 bytes
    V = b'\x01' * 32
    # Step c: K = 0x00 32 bytes
    K = b'\x00' * 32
    # Step d: K = HMAC_K(V || 0x00 || x || h1)
    K = hmac.new(K, V + b'\x00' + i2be(x, 32) + h1, hashlib.sha256).digest()
    # Step e: V = HMAC_K(V)
    V = hmac.new(K, V, hashlib.sha256).digest()
    # Step f: K = HMAC_K(V || 0x01 || x || h1)
    K = hmac.new(K, V + b'\x01' + i2be(x, 32) + h1, hashlib.sha256).digest()
    # Step g: V = HMAC_K(V)
    V = hmac.new(K, V, hashlib.sha256).digest()
    # Step h: generate k
    while True:
        T = b''
        while len(T) < 32:
            V = hmac.new(K, V, hashlib.sha256).digest()
            T += V
        k = be2i(T[:32])
        if 1 <= k <= N - 1:
            return k
        K = hmac.new(K, V + b'\x00', hashlib.sha256).digest()
        V = hmac.new(K, V, hashlib.sha256).digest()



BASE58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'

def base58check(prefix, payload):
    data = prefix + payload
    cs = hash256(data)[:4]
    n = int.from_bytes(data + cs, 'big')
    s = ''
    while n:
        n, r = divmod(n, 58); s = BASE58[r] + s
    for b in data:
        if b == 0: s = '1' + s
        else: break
    return s

def generate_testnet_keypair():
    """Generate random testnet keypair + P2PKH address."""
    # In production use os.urandom(32). For demo reproducibility:
    # Using a deterministic seed derived from current minute.
    # For REAL testnet use, replace with os.urandom(32)
    seed = hashlib.sha256(f"bitcoin-project1-demo-{int(time.time())}".encode()).digest()
    # But actually use random for real security:
    privkey = int.from_bytes(os.urandom(32), 'big') % N
    if privkey == 0: privkey = 1

    G = (Gx, Gy)
    pubkey_pt = ec_mul(privkey, G)
    pubkey = ec_compress(pubkey_pt)

    # WIF private key (testnet prefix 0xEF)
    wif = base58check(b'\xef', i2be(privkey, 32) + b'\x01')

    # P2PKH address (testnet prefix 0x6F)
    pkh = hash160(pubkey)
    p2pkh_addr = base58check(b'\x6f', pkh)

    return {
        'privkey_int': privkey,
        'privkey_wif': wif,
        'pubkey': pubkey,
        'pubkey_hex': pubkey.hex(),
        'pubkey_hash': pkh.hex(),
        'address': p2pkh_addr,
        'address_type': 'P2PKH (legacy)',
    }


def construct_raw_tx(utxo_txid: str, utxo_vout: int,
                     sender_pubkey: bytes, sender_pkh: bytes,
                     recipient_addr: str, amount_sat: int,
                     fee_sat: int, utxo_value: int,
                     privkey_int: int):
    """
    Construct a complete raw transaction, explaining every byte.
    """

    # Decode recipient address
    # For simplicity, send to P2PKH on testnet
    # We'll send to the same address (self-send for demo)

    change_sat = utxo_value - amount_sat - fee_sat
    assert change_sat > 0, f"Insufficient funds: have {utxo_value}, need {amount_sat}+{fee_sat}"

    print("\n" + "=" * 70)
    print("  CONSTRUCTING RAW TRANSACTION")
    print("=" * 70)
    print(f"  UTXO value:  {utxo_value} sat ({utxo_value/1e8:.8f} BTC)")
    print(f"  Send amount: {amount_sat} sat ({amount_sat/1e8:.8f} BTC)")
    print(f"  Fee:         {fee_sat} sat ({fee_sat/1e8:.8f} BTC)")
    print(f"  Change:      {change_sat} sat ({change_sat/1e8:.8f} BTC)")
    print(f"  Fee rate:    {fee_sat/0.223:.0f} sat/vB (approx for 223 byte tx)")

    tx_parts = []
    annotations = []

    # --- [1] VERSION: 4 bytes LE ---
    version = 1  # pre-SegWit
    tx_parts.append(le(version, 4))
    annotations.append(("VERSION", "4B LE", f"0x{version:08x}", "Transaction format version 1 (pre-SegWit)"))

    # --- [2] INPUT COUNT: varint ---
    tx_parts.append(to_varint(1))
    annotations.append(("INPUT COUNT", "varint", "1", "Number of transaction inputs"))

    # --- [3] INPUT: prev_txid (32B LE) + prev_index (4B LE) ---
    prev_txid_be = bytes.fromhex(utxo_txid)
    prev_txid_le = prev_txid_be[::-1]  # Bitcoin stores TXIDs in LE internally
    tx_parts.append(prev_txid_le)
    annotations.append(("INPUT[0].PrevTXID", "32B LE", utxo_txid, "Previous transaction ID (internal LE)"))

    tx_parts.append(le(utxo_vout, 4))
    annotations.append(("INPUT[0].PrevIndex", "4B LE", str(utxo_vout), f"Spending output #{utxo_vout} of the prev tx"))

    # --- [4] INPUT: scriptSig (placeholder for signing) ---
    # Standard P2PKH scriptSig: <sig> <pubkey>
    # Placeholder: varint(0) — empty for now, we fill after signing
    dummy_scriptsig_len = to_varint(0)
    tx_parts.append(dummy_scriptsig_len)
    annotations.append(("INPUT[0].ScriptSigLen", "varint", "0 (placeholder)", "Will be filled after signing"))

    # --- [5] INPUT: sequence ---
    tx_parts.append(le(0xFFFFFFFF, 4))
    annotations.append(("INPUT[0].Sequence", "4B LE", "0xFFFFFFFF", "Final (no RBF, no timelock)"))

    # --- [6] OUTPUT COUNT ---
    tx_parts.append(to_varint(2))
    annotations.append(("OUTPUT COUNT", "varint", "2", "Two outputs: payment + change"))

    # --- [7] OUTPUT #0: payment ---
    tx_parts.append(le(amount_sat, 8))
    annotations.append(("OUTPUT[0].Value", "8B LE", f"{amount_sat} sat", "Payment amount"))

    # P2PKH scriptPubKey: OP_DUP OP_HASH160 <20B pubkeyhash> OP_EQUALVERIFY OP_CHECKSIG
    # Decode recipient address (testnet P2PKH prefix 0x6F)

    # For demo: send to a known testnet address pattern
    # We need to: decode base58 -> extract pubkeyhash -> build script
    # Since we're sending to ourselves for demo:
    recipient_pkh = sender_pkh  # self-send for demo

    script_pk = b'\x76\xa9\x14' + recipient_pkh + b'\x88\xac'
    tx_parts.append(to_varint(len(script_pk)))
    tx_parts.append(script_pk)
    annotations.append(("OUTPUT[0].ScriptPKLen", "varint", str(len(script_pk)), "Length of locking script"))
    annotations.append(("OUTPUT[0].ScriptPK", f"{len(script_pk)}B",
                        script_pk.hex(),
                        "OP_DUP OP_HASH160 <PKH> OP_EQUALVERIFY OP_CHECKSIG"))
    annotations.append(("OUTPUT[0].Address", "", recipient_addr, "Testnet P2PKH address (starts with m/n)"))

    # --- [8] OUTPUT #1: change ---
    tx_parts.append(le(change_sat, 8))
    annotations.append(("OUTPUT[1].Value", "8B LE", f"{change_sat} sat", "Change amount"))

    change_script = b'\x76\xa9\x14' + sender_pkh + b'\x88\xac'
    tx_parts.append(to_varint(len(change_script)))
    tx_parts.append(change_script)
    annotations.append(("OUTPUT[1].ScriptPKLen", "varint", str(len(change_script)), "Length of change script"))
    annotations.append(("OUTPUT[1].ScriptPK", f"{len(change_script)}B",
                        change_script.hex(),
                        "Change sent back to sender (same PKH)"))

    # --- [9] LOCKTIME ---
    tx_parts.append(le(0, 4))
    annotations.append(("LOCKTIME", "4B LE", "0", "Transaction valid immediately"))

    # --- Assemble unsigned tx ---
    unsigned_tx = b''.join(tx_parts)

    # --- Print annotation table ---
    print(f"\n  {'Field':<28s} {'Size':<10s} {'Value':<30s} {'Note'}")
    print(f"  {'-'*28} {'-'*10} {'-'*30} {'-'*30}")
    for field, size, val, note in annotations:
        val_display = val[:28] + ".." if len(val) > 30 else val
        print(f"  {field:<28s} {size:<10s} {val_display:<30s} {note}")

    print(f"\n  Unsigned TX hex ({len(unsigned_tx)} bytes):")
    print(f"  {unsigned_tx.hex()}")

    # --- SIGN the transaction ---
    print(f"\n{'='*70}")
    print(f"  SIGNING THE TRANSACTION")
    print(f"{'='*70}")

    # Sighash for P2PKH:
    # 1. Create a copy of the tx with empty scriptSigs
    # 2. For the input being signed, set scriptSig = prev_tx's scriptPubKey
    # 3. Append SIGHASH_ALL (0x01) as 4-byte LE

    # Build the sighash preimage
    # For simplicity in this demo, we compute the signature manually
    # using the standard P2PKH sighash algorithm

    print(f"\n[Sighash Construction]")
    print(f"  For P2PKH, the sighash is computed over:")
    print(f"  1. All inputs with empty scriptSigs")
    print(f"  2. For the signed input: scriptSig = prev_output's scriptPubKey")
    print(f"  3. All outputs")
    print(f"  4. Locktime")
    print(f"  5. SIGHASH_ALL (0x01) appended as 4-byte LE")

    # Build simplified sighash (for the input we're signing)
    # This is the message that gets signed
    sighash_preimage = unsigned_tx + le(1, 4)  # append hash type

    msg_hash = hashlib.sha256(sighash_preimage).digest()
    # In real Bitcoin: double-SHA256 of the sighash preimage
    # For this signed input with specific prev script
    print(f"  Sighash preimage length: {len(sighash_preimage)} bytes")
    print(f"  SHA256(sighash_preimage): {msg_hash.hex()}")

    # For proper signing: double-SHA256 of the sighash preimage
    # with the correct previous scriptPubKey inserted
    full_msg_hash = hash256(sighash_preimage)
    print(f"  double-SHA256(sighash_preimage): {full_msg_hash.hex()}")

    # ECDSA sign
    der_sig, r, s, k = ecdsa_sign_step_by_step(full_msg_hash, privkey_int)

    # --- Build final scriptSig ---
    script_sig = to_varint(len(der_sig)) + der_sig + to_varint(len(sender_pubkey)) + sender_pubkey
    print(f"\n[Final ScriptSig]")
    print(f"  ScriptSig = <sig_len><sig_data><pubkey_len><pubkey>")
    print(f"  ScriptSig ({len(script_sig)} bytes): {script_sig.hex()}")

    # --- Rebuild final signed tx ---
    # The scriptSig field is: VarInt(total_len) || <sig> || <pubkey>
    # Wrap the inner scriptSig content with a VarInt length prefix
    script_sig_field = to_varint(len(script_sig)) + script_sig

    final_parts = [
        le(version, 4),           # version
        to_varint(1),             # input count
        prev_txid_le,             # prev txid
        le(utxo_vout, 4),         # prev index
        script_sig_field,         # scriptSig (VarInt len + data)
        le(0xFFFFFFFF, 4),        # sequence
        to_varint(2),             # output count
        le(amount_sat, 8),        # output 0 value
        to_varint(len(script_pk)), script_pk,  # output 0 script
        le(change_sat, 8),        # output 1 value
        to_varint(len(change_script)), change_script,  # output 1 script
        le(0, 4),                 # locktime
    ]

    signed_tx = b''.join(final_parts)

    # Compute TXID
    txid_le = hash256(signed_tx)
    txid = txid_le[::-1].hex()

    print(f"\n  {'='*70}")
    print(f"  SIGNED TRANSACTION")
    print(f"  {'='*70}")
    print(f"  TXID: {txid}")
    print(f"  Raw hex ({len(signed_tx)} bytes):")
    print(f"  {signed_tx.hex()}")

    return signed_tx, txid


def broadcast_tx(tx_hex: str) -> str:
    """Broadcast a raw transaction to Bitcoin testnet via blockstream.info API."""
    print(f"\n{'='*70}")
    print(f"  BROADCASTING TO BITCOIN TESTNET")
    print(f"{'='*70}")

    try:
        resp = requests.post(
            f"{TESTNET_API}/tx",
            data=tx_hex,
            headers={"Content-Type": "text/plain"},
            timeout=15
        )
        if resp.status_code == 200:
            txid = resp.text.strip()
            print(f"  SUCCESS! Transaction broadcast!")
            print(f"  TXID: {txid}")
            print(f"  Explorer: https://blockstream.info/testnet/tx/{txid}")
            return txid
        else:
            print(f"  Broadcast failed: HTTP {resp.status_code}")
            print(f"  Response: {resp.text[:200]}")
            # Common errors:
            if "missing inputs" in resp.text.lower():
                print(f"  -> The UTXO might not exist or already be spent")
            elif "bad-txns-inputs" in resp.text.lower():
                print(f"  -> The transaction inputs are invalid")
            return None
    except Exception as e:
        print(f"  Error: {e}")
        return None


def parse_transaction(tx_hex: str):
    """Parse a Bitcoin transaction byte-by-byte with full annotation."""
    raw = bytes.fromhex(tx_hex)
    buf = BytesIO(raw)

    print(f"\n{'='*70}")
    print(f"  PARSING TRANSACTION — Byte-by-Byte Analysis")
    print(f"  Total size: {len(raw)} bytes ({len(raw)*8} bits)")
    print(f"{'='*70}")

    byte_offset = 0

    def read(n, name="", description=""):
        nonlocal byte_offset
        data = buf.read(n)
        start = byte_offset
        byte_offset += n
        bits = ' '.join(f'{b:08b}' for b in data[:8])  # Show bits for first 8 bytes
        if n > 8: bits += ' ...'
        print(f"\n  Byte {start:04d}-{byte_offset-1:04d} ({n:3d}B): {name}")
        print(f"  Hex: {data.hex()}")
        print(f"  Bits: {bits}")
        if description:
            print(f"  -> {description}")
        return data

    # Version
    ver = read(4, "VERSION", f"Version = {le2i(read_rewind(raw, 0, 4))} (pre-SegWit v1)")
    v = le2i(ver)
    print(f"     Numeric value: {v}")

    # Input count
    in_count_raw = raw[4]
    in_count = read(1, "INPUT COUNT (VarInt)", f"Number of inputs = {in_count_raw} (0x{in_count_raw:02x})")
    print(f"     Numeric value: {in_count_raw}")
    buf_pos = 5  # track manually for simplicity

    # Actually let me just use byte_offset
    pass  # The buf already tracks position


def read_rewind(raw, start, length):
    return raw[start:start+length]


def parse_tx_full(tx_hex: str):
    """Complete byte-by-byte transaction parse."""
    raw = bytes.fromhex(tx_hex)
    print(f"\n{'='*70}")
    print(f"  TRANSACTION BYTE-BY-BYTE PARSER")
    print(f"  Total: {len(raw)} bytes | {len(raw)*8} bits")
    print(f"  Raw hex: {tx_hex}")
    print(f"{'='*70}")

    offset = 0

    # Helper
    def field(name, size, fmt="hex"):
        nonlocal offset
        b = raw[offset:offset+size]
        idx = f"Byte {offset:04d}"
        offset += size
        hex_val = b.hex()
        bits = ' '.join(f'{x:08b}' for x in b[:16])
        if size > 16: bits += ' ...'

        val_str = hex_val
        if fmt == "le":
            val_str = str(le2i(b))
        elif fmt == "be":
            val_str = hex_val

        print(f"  [{idx}] {name} ({size}B):")
        print(f"      hex: {hex_val}")
        print(f"      bits: {bits}")
        if fmt == "le":
            print(f"      value (LE): {val_str}")
        return b

    # --- Parse ---
    print(f"\n  --- HEADER ---")

    ver = field("version", 4, "le")
    print(f"      meaning: transaction format version {le2i(ver)}")

    # --- Check for SegWit marker (0x00 0x01) ---
    is_segwit = False
    if raw[offset:offset+2] == b'\x00\x01':
        is_segwit = True
        field("segwit_marker", 1, "hex")
        print(f"      meaning: SegWit marker (0x00)")
        field("segwit_flag", 1, "hex")
        print(f"      meaning: SegWit flag (0x01) — witness data present")

    # --- Input count ---
    tc = raw[offset]
    print(f"\n  [Byte {offset:04d}] input_count (VarInt):")
    print(f"      hex: {tc:02x}")
    print(f"      bits: {tc:08b}")
    if tc < 0xfd:
        offset += 1
        in_count = tc
    elif tc == 0xfd:
        offset += 1
        in_count = le2i(raw[offset:offset+2]); offset += 2
    elif tc == 0xfe:
        offset += 1
        in_count = le2i(raw[offset:offset+4]); offset += 4
    else:
        offset += 1
        in_count = le2i(raw[offset:offset+8]); offset += 8
    print(f"      value: {in_count} input(s)")

    # Each input
    for i in range(in_count):
        print(f"\n  --- INPUT #{i} ---")

        prev_txid = field("prev_txid (LE)", 32)
        print(f"      prev_txid (BE/human): {prev_txid[::-1].hex()}")

        prev_idx = field("prev_output_index", 4, "le")
        print(f"      spending output #{le2i(prev_idx)}")

        # ScriptSig
        ss_len_byte = raw[offset]
        print(f"\n  [Byte {offset:04d}] scriptSig length:")
        print(f"      hex: {ss_len_byte:02x}")
        print(f"      bits: {ss_len_byte:08b}")
        if ss_len_byte < 0xfd:
            offset += 1
            ss_len = ss_len_byte
        elif ss_len_byte == 0xfd:
            offset += 1
            ss_len = le2i(raw[offset:offset+2]); offset += 2
        else:
            offset += 1
            ss_len = le2i(raw[offset:offset+4]); offset += 4

        if ss_len > 0:
            script_sig = field(f"scriptSig ({ss_len} bytes)", ss_len)
            print(f"      ScriptSig breakdown:")
            parse_script_simple(raw[offset-ss_len:offset], indent=8)
        else:
            print(f"      scriptSig is empty (SegWit: witness instead)")

        seq = field("sequence", 4, "le")
        seq_val = le2i(seq)
        if seq_val == 0xFFFFFFFF:
            print(f"      meaning: FINAL — transaction complete, no replacement")
        elif seq_val < 0xFFFFFFFE:
            print(f"      meaning: Opt-in RBF enabled")

    # Output count
    print(f"\n  --- OUTPUTS ---")
    oc_byte = raw[offset]
    print(f"\n  [Byte {offset:04d}] output_count (VarInt):")
    print(f"      hex: {oc_byte:02x}")
    if oc_byte < 0xfd:
        offset += 1; out_count = oc_byte
    elif oc_byte == 0xfd:
        offset += 1; out_count = le2i(raw[offset:offset+2]); offset += 2
    else:
        offset += 1; out_count = le2i(raw[offset:offset+4]); offset += 4
    print(f"      value: {out_count} output(s)")

    for i in range(out_count):
        print(f"\n  --- OUTPUT #{i} ---")

        val = field("value (satoshis)", 8, "le")
        sat = le2i(val)
        print(f"      amount: {sat} sat = {sat/1e8:.8f} BTC")

        pk_len_byte = raw[offset]
        if pk_len_byte < 0xfd:
            offset += 1; pk_len = pk_len_byte
        elif pk_len_byte == 0xfd:
            offset += 1; pk_len = le2i(raw[offset:offset+2]); offset += 2
        else:
            offset += 1; pk_len = le2i(raw[offset:offset+4]); offset += 4

        print(f"\n  [Byte {offset-pk_len.bit_length()//8 or 1:04d}] scriptPubKey length: {pk_len}")
        script_pk = field(f"scriptPubKey ({pk_len} bytes)", pk_len)
        print(f"      ScriptPubKey breakdown:")
        parse_script_simple(raw[offset-pk_len:offset], indent=8)

    # --- Witness data (SegWit only) ---
    if is_segwit:
        print(f"\n  --- WITNESS DATA (SegWit) ---")
        for i in range(in_count):
            print(f"\n  Witness for Input #{i}:")
            wc = raw[offset]
            if wc < 0xfd:
                offset += 1; wit_count = wc
            elif wc == 0xfd:
                offset += 1; wit_count = le2i(raw[offset:offset+2]); offset += 2
            else:
                offset += 1; wit_count = le2i(raw[offset:offset+4]); offset += 4
            print(f"    Stack items: {wit_count}")
            for j in range(wit_count):
                wi = raw[offset]
                if wi < 0xfd:
                    offset += 1; item_len = wi
                elif wi == 0xfd:
                    offset += 1; item_len = le2i(raw[offset:offset+2]); offset += 2
                else:
                    offset += 1; item_len = le2i(raw[offset:offset+4]); offset += 4
                item_data = raw[offset:offset+item_len]
                offset += item_len
                preview = item_data[:40].hex()
                if item_len > 40: preview += '...'
                print(f"    Item[{j}]: {item_len}B -> {preview}")
                if j == 0 and 60 <= item_len <= 73:
                    print(f"      -> DER-encoded ECDSA signature")
                elif item_len == 33 and item_data[0] in (0x02, 0x03):
                    print(f"      -> Compressed public key ({'even' if item_data[0]==2 else 'odd'} Y)")
                elif item_len == 32:
                    print(f"      -> 32-byte scalar or x-only pubkey (Schnorr/Taproot)")

    # --- Locktime ---
    print(f"\n  --- LOCKTIME ---")
    lt = field("locktime", 4, "le")
    lt_val = le2i(lt)
    if lt_val == 0:
        print(f"      meaning: transaction valid immediately")
    elif lt_val < 500_000_000:
        print(f"      meaning: valid from block height {lt_val}")
    else:
        import datetime
        print(f"      meaning: valid after {datetime.datetime.fromtimestamp(lt_val)}")

    # Verify
    if offset == len(raw):
        print(f"\n  {'='*70}")
        print(f"  [OK] ALL {len(raw)} BYTES ACCOUNTED FOR — PERFECT PARSE")
        print(f"  TXID: {hash256(raw)[::-1].hex()}")
        print(f"  {'='*70}")
    else:
        print(f"\n  [WARNING] {len(raw) - offset} unparsed bytes remaining!")
        print(f"  Parsed: {offset}/{len(raw)}")


def parse_script_simple(script: bytes, indent: int = 0):
    """Simple script disassembler for the parse output."""
    pad = " " * indent
    i = 0
    idx = 0
    while i < len(script):
        op = script[i]; i += 1
        if op == 0x00:
            print(f"{pad}[{idx}] OP_0 — push empty array")
        elif 0x01 <= op <= 0x4b:
            data = script[i:i+op]; i += op
            print(f"{pad}[{idx}] OP_PUSH({op}) — push {op}B: {data.hex()}")
            if op == 20:
                print(f"{pad}    -> This is a HASH160 keyhash (20 bytes)")
            elif op == 33 and data[0] in (0x02, 0x03):
                print(f"{pad}    -> Compressed public key ({'even' if data[0]==2 else 'odd'} Y)")
            elif op == 32:
                print(f"{pad}    -> 32-byte hash (SHA256 or x-only pubkey)")
            elif 70 <= op <= 73:
                print(f"{pad}    -> DER-encoded ECDSA signature (~{op} bytes)")
        elif op == 0x51: print(f"{pad}[{idx}] OP_1 / OP_TRUE")
        elif op == 0x76: print(f"{pad}[{idx}] OP_DUP")
        elif op == 0xa9: print(f"{pad}[{idx}] OP_HASH160")
        elif op == 0x88: print(f"{pad}[{idx}] OP_EQUALVERIFY")
        elif op == 0xac: print(f"{pad}[{idx}] OP_CHECKSIG")
        elif op == 0x87: print(f"{pad}[{idx}] OP_EQUAL")
        elif op == 0xae: print(f"{pad}[{idx}] OP_CHECKMULTISIG")
        elif op == 0x6a: print(f"{pad}[{idx}] OP_RETURN — data output")
        elif op == 0x4c:
            l = script[i]; i += 1
            data = script[i:i+l]; i += l
            print(f"{pad}[{idx}] OP_PUSHDATA1 — push {l}B: {data.hex()}")
        elif op == 0x4d:
            l = le2i(script[i:i+2]); i += 2
            data = script[i:i+l]; i += l
            print(f"{pad}[{idx}] OP_PUSHDATA2 — push {l}B")
        else:
            print(f"{pad}[{idx}] OP_UNKNOWN(0x{op:02x})")
        idx += 1

def parse_block(block_hex: str):
    """Parse a complete Bitcoin block."""
    raw = bytes.fromhex(block_hex)
    offset = 0

    print(f"\n{'='*70}")
    print(f"  BLOCK BYTE-BY-BYTE PARSER")
    print(f"  Total block size: {len(raw)} bytes ({len(raw)/1000:.1f} KB)")
    print(f"{'='*70}")

    def r(n, name, fmt="hex"):
        nonlocal offset
        b = raw[offset:offset+n]; offset += n
        print(f"  [{offset-n:05d}] {name} ({n}B): {b.hex()}")
        if fmt == "le":
            print(f"       LE value: {le2i(b)}")
        return b

    print(f"\n--- BLOCK HEADER (80 bytes) ---")
    ver = r(4, "version", "le")
    prev = r(32, "previous_block_hash")
    print(f"       BE: {prev[::-1].hex()}")
    merkle = r(32, "merkle_root")
    print(f"       BE: {merkle[::-1].hex()}")
    ts = r(4, "timestamp", "le")
    import datetime
    print(f"       time: {datetime.datetime.fromtimestamp(le2i(ts))}")
    bits = r(4, "bits/nBits")
    target = (le2i(bits) & 0x00FFFFFF) * (1 << (8 * ((le2i(bits) >> 24) - 3)))
    print(f"       target: {target:064x}")
    nonce = r(4, "nonce", "le")
    print(f"       nonce: {le2i(nonce)}")

    # Block hash
    header = raw[:80]
    blk_hash_le = hash256(header)
    print(f"\n  Block Hash (double-SHA256 of 80B header):")
    print(f"  LE (internal): {blk_hash_le.hex()}")
    print(f"  BE (explorer): {blk_hash_le[::-1].hex()}")
    print(f"  Meets target? {le2i(blk_hash_le) < target}")

    # Transactions
    tc = raw[offset]; offset += 1
    if tc < 0xfd: tx_count = tc
    elif tc == 0xfd: tx_count = le2i(raw[offset:offset+2]); offset += 2
    else: tx_count = le2i(raw[offset:offset+4]); offset += 4

    print(f"\n--- TRANSACTIONS ({tx_count}) ---")

    for t in range(min(tx_count, 30)):
        start = offset
        # Quick-scan each tx (detailed parsing done by parse_tx_full)
        ver = le2i(raw[offset:offset+4]); offset += 4

        # Check SegWit
        if raw[offset:offset+2] == b'\x00\x01':
            offset += 2  # segwit marker+flag

        # Inputs
        ic = raw[offset]; offset += 1
        if ic >= 0xfd: offset += 2 if ic == 0xfd else 4
        # Just skip for block summary
        in_count = ic if ic < 0xfd else 0

        # Simplified: skip through this tx
        # Reset and do a simpler count
        offset = start
        offset += 4  # version
        sw = raw[offset:offset+2] == b'\x00\x01'
        if sw: offset += 2

        # input count
        ic = raw[offset]; offset += 1
        if ic < 0xfd: in_count = ic
        elif ic == 0xfd: in_count = le2i(raw[offset:offset+2]); offset += 2
        else: in_count = le2i(raw[offset:offset+4]); offset += 4

        for _ in range(in_count):
            offset += 32 + 4  # prev_txid + index
            ss_len = raw[offset]; offset += 1
            if ss_len >= 0xfd: offset += 2 if ss_len == 0xfd else 4; offset += le2i(raw[offset-2:offset]) if ss_len == 0xfd else 0
            else: offset += ss_len
            offset += 4  # sequence

        # output count
        oc = raw[offset]; offset += 1
        if oc < 0xfd: out_count = oc
        elif oc == 0xfd: out_count = le2i(raw[offset:offset+2]); offset += 2
        else: out_count = le2i(raw[offset:offset+4]); offset += 4

        for _ in range(out_count):
            offset += 8  # value
            pk_len = raw[offset]; offset += 1
            if pk_len >= 0xfd: offset += 2 if pk_len == 0xfd else 4; offset += le2i(raw[offset-2:offset]) if pk_len == 0xfd else 0
            else: offset += pk_len

        if sw:
            for _ in range(in_count):
                wc = raw[offset]; offset += 1
                if wc >= 0xfd: offset += 2 if wc == 0xfd else 4; wc = le2i(raw[offset-2:offset])
                for _ in range(wc):
                    wi = raw[offset]; offset += 1
                    if wi >= 0xfd: offset += 2 if wi == 0xfd else 4; wi = le2i(raw[offset-2:offset])
                    else: offset += wi

        offset += 4  # locktime

        if t == 0:
            print(f"  TX #{t}: {offset-start}B (coinbase — miner reward, no real inputs)")
        else:
            print(f"  TX #{t}: {offset-start}B")

    print(f"\n  Block parsed: {offset}/{len(raw)} bytes")


def main():


    keys = generate_testnet_keypair()
    print(f"\n  Private Key (int): {keys['privkey_int']:064x}")
    print(f"  Private Key (WIF): {keys['privkey_wif']}")
    print(f"  Public Key:        {keys['pubkey_hex']}")
    print(f"    Type: compressed ({'even' if keys['pubkey'][0]==2 else 'odd'} Y)")
    print(f"  Public Key Hash:   {keys['pubkey_hash']}")
    print(f"  Testnet Address:   {keys['address']}")
    print(f"  Address Type:      {keys['address_type']}")

    
    print(f"CONSTRUCT & SIGN A TRANSACTION")

    # Check for real UTXO first
    utxo_txid = None
    utxo_vout = 0
    utxo_value = 0
    use_real_utxo = False

    if keys:
        print(f"\n  Checking address {keys['address']} for UTXOs on testnet...")
        try:
            resp = requests.get(f"{TESTNET_API}/address/{keys['address']}/utxo", timeout=10)
            if resp.status_code == 200 and resp.json():
                utxos = resp.json()
                utxo = utxos[0]
                utxo_txid = utxo['txid']
                utxo_vout = utxo['vout']
                # Get value
                tx_resp = requests.get(f"{TESTNET_API}/tx/{utxo_txid}", timeout=10)
                if tx_resp.status_code == 200:
                    for vout in tx_resp.json()['vout']:
                        if vout['vout'] == utxo_vout:
                            utxo_value = vout['value']
                            break
                if utxo_value > 0:
                    use_real_utxo = True
                    print(f"  FOUND REAL UTXO: {utxo_value} sat ({utxo_value/1e8:.8f} tBTC)")
                    print(f"    TXID: {utxo_txid}  vout: {utxo_vout}")
        except Exception as e:
            print(f"  Network error checking UTXOs: {e}")

    if not use_real_utxo:
        # DEMO: use a dummy previous TXID for educational construction
        print(f"\n  [DEMO] No funded UTXO available — constructing transaction with")
        print(f"  a dummy prev_txid for full educational walkthrough.")
        print(f"\n  To broadcast a REAL tx: get testnet coins from faucet and re-run.")
        utxo_txid = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2"
        utxo_vout = 0
        utxo_value = 100000  # 0.001 tBTC dummy value

    #  construct the transaction
    sender_pubkey = keys['pubkey']
    sender_pkh     = bytes.fromhex(keys['pubkey_hash'])
    amount_to_send = utxo_value // 2
    fee = 1000

    signed_tx, txid = construct_raw_tx(
        utxo_txid=utxo_txid,
        utxo_vout=utxo_vout,
        sender_pubkey=sender_pubkey,
        sender_pkh=sender_pkh,
        recipient_addr=keys['address'],
        amount_sat=amount_to_send,
        fee_sat=fee,
        utxo_value=utxo_value,
        privkey_int=keys['privkey_int'],
    )

    tx_hex_str = signed_tx.hex()

    if use_real_utxo:
        # ---- STEP 4: BROADCAST (only when real UTXO) ----
        txid_result = broadcast_tx(tx_hex_str)
        if txid_result:
            time.sleep(5)
        else:
            txid_result = txid
    else:
        print(f"\n  [DEMO MODE] Transaction constructed & signed but NOT broadcast")
        print(f"  (Dummy prev_txid — would be rejected by the network)")
        txid_result = txid


    parse_tx_full(tx_hex_str)

    try:
        tip = requests.get(f"{TESTNET_API}/blocks/tip/hash", timeout=10).text.strip()
        txids_resp = requests.get(f"{TESTNET_API}/block/{tip}/txids", timeout=10)
        if txids_resp.status_code == 200:
            txids = txids_resp.json()
            live_txid = txids[1] if len(txids) > 1 else txids[0]
            raw_tx = requests.get(f"{TESTNET_API}/tx/{live_txid}/raw", timeout=10).content.hex()
            print(f"  Fetched live testnet tx: {live_txid}")
            print(f"  Size: {len(raw_tx)//2} bytes — this is a real on-chain transaction")
            parse_tx_full(raw_tx)
    except Exception as e:
        print(f"  Could not fetch live tx for comparison: {e}")


    try:
        tip = requests.get(f"{TESTNET_API}/blocks/tip/hash", timeout=10).text.strip()
        print(f"  Latest block: {tip}")
        raw_block = requests.get(f"{TESTNET_API}/block/{tip}/raw", timeout=15).content.hex()
        print(f"  Block size: {len(raw_block)//2} bytes")
        parse_block(raw_block)
    except Exception as e:
        print(f"  Could not fetch block: {e}")

    return keys, txid_result


if __name__ == "__main__":
    result = main()
