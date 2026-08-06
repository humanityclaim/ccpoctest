# -*- coding: utf-8 -*-
"""多账户验证: 对已知 4D 状态派生账户 N 的 BTC/ETH 指纹,
构造只含该指纹的 bloom, 跑 GPU, 检查是否命中且账户号正确。
用法: python verify_multi_acct.py <acct> [rng_offset] [uid] [sys] [tr] [ssr] [path] [words]
  默认: uid=0x1a2be87c sys=0 tr=0 ssr=0 rng_offset=0 path=BIP84 words=24
  path: BIP84/BIP44/BIP49 (0/1/2)
"""
import sys, os, struct, hashlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from yasmar import coldcard_random_bytes
from bip32_derive import BIP32Node, entropy_to_mnemonic, mnemonic_to_seed, _evm_keccak

def sha256(b): return hashlib.sha256(b).digest()
def hash160(b): return hashlib.new("ripemd160", sha256(b)).digest()

def fp_btc_acct(seed, acct, purpose=84, bip49=False):
    words = entropy_to_mnemonic(seed)
    seedb = mnemonic_to_seed(words)
    root = BIP32Node.from_seed(seedb)
    node = root.derive_path("m/%d'/0'/%d'/0/0" % (purpose, acct))
    fpb = hash160(node.pubbytes)
    if bip49:
        fpb = hashlib.new('ripemd160', hashlib.sha256(b'\x00\x14' + fpb).digest()).digest()
    return fpb

def fp_eth_acct(seed, acct):
    words = entropy_to_mnemonic(seed)
    seedb = mnemonic_to_seed(words)
    root = BIP32Node.from_seed(seedb)
    node = root.derive_path("m/44'/60'/%d'/0/0" % acct)
    return bytes.fromhex(_evm_keccak(node.pubbytes)[2:])

def hashes_for(bloom_words, data):
    d = sha256(data)
    out = []
    for i in range(8):
        hv = struct.unpack(">I", d[i*4:i*4+4])[0]
        out.append(hv % (bloom_words * 64))
    return out

def main():
    acct = int(sys.argv[1])
    rng_offset = int(sys.argv[2]) if len(sys.argv) > 2 else 0
    uid = int(sys.argv[3], 0) if len(sys.argv) > 3 else 0x1a2be87c
    sys_val = int(sys.argv[4]) if len(sys.argv) > 4 else 0
    tr_val = int(sys.argv[5]) if len(sys.argv) > 5 else 0
    ssr_val = int(sys.argv[6]) if len(sys.argv) > 6 else 0
    path_arg = sys.argv[7] if len(sys.argv) > 7 else 'BIP84'
    nwords = int(sys.argv[8]) if len(sys.argv) > 8 else 24
    path_map = {'BIP84':(84,False), 'BIP44':(44,False), 'BIP49':(49,True), '0':(84,False), '1':(44,False), '2':(49,True)}
    purpose, bip49 = path_map.get(path_arg, (84, False))

    raw = coldcard_random_bytes(32, uid, sys_val, tr_val, ssr_val, rng_offset=rng_offset)
    seed = sha256(raw)  # v4.0.0: sha256s (single)
    if nwords == 12:
        seed = seed[:16]
    fpb = fp_btc_acct(seed, acct, purpose=purpose, bip49=bip49)
    fpe = fp_eth_acct(seed, acct)
    print("acct=%d rng_offset=%d uid=0x%x sys=%d tr=%d ssr=%d path=%s words=%d" % (acct, rng_offset, uid, sys_val, tr_val, ssr_val, path_arg, nwords))
    print("fp_btc=%s fp_eth=%s" % (fpb.hex(), fpe.hex()))
    # 单独测试: 只放 btc 指纹
    for tag, fp in (("btc", fpb), ("eth", fpe)):
        bloom_words = 2048
        bloom = bytearray(bloom_words * 8)
        for b in hashes_for(bloom_words, fp):
            bloom[b >> 3] |= 1 << (b & 7)
        fn = "v_%s_%d.bin" % (tag, acct)
        with open(fn, "wb") as f:
            f.write(bytes(bloom))
        print("wrote", fn, "fp_bits_set:", sum(bin(x).count("1") for x in bloom))
    # 双链一起
    bloom_words = 2048
    bloom = bytearray(bloom_words * 8)
    for fp in (fpb, fpe):
        for b in hashes_for(bloom_words, fp):
            bloom[b >> 3] |= 1 << (b & 7)
    with open("v_both_%d.bin" % acct, "wb") as f:
        f.write(bytes(bloom))
    print("wrote v_both_%d.bin" % acct)

if __name__ == "__main__":
    main()
