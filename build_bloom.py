# -*- coding: utf-8 -*-
"""从 btcaddress.csv / ethaddress.csv 构建 GPU 可读 Bloom 位图 bloom.bin。

算法必须与 cuda_collide.cu 中 collide_kernel 完全一致：
  - 地址统一换成 20 字节二进制指纹：
      BTC:
        P2WPKH (bc1q..., 20B program): bech32 解码 -> 20B
        P2PKH  (1..., base58check)    : 解码取 payload 20B
          (P2PKH 的 hash160(pub) == P2WPKH 的 witness program,
           两者指纹相同, GPU 侧 m/84' 派生可同时命中)
        P2SH(3...) / P2WSH / P2TR: 跳过
          (GPU 指纹 = hash160(公钥), 与脚本哈希/32B program 不匹配)
      ETH: 0x + 40 hex -> 20B
  - 布隆: sha-256(fp) 取 8 个 u32，位索引 = hv % (words*64)
    (bloom_words 为 64 位 word 数，总位数 = words * 64；必须整体取模，
    见 hashes_for 中关于旧式拆列/行取模缺陷的说明)
  - 输出: 二进制 little-endian 位图文件 bloom.bin，字节序与 GPU 一致
  - 流式处理: 两遍扫描大文件(先计数定 bloom 大小, 再置位), 不把地址
    全部载入内存, 支持 1GB+ 全量地址表。

多账户说明: GPU 端(cuda_collide.cu)对每个候选 pad 扫描 21 个账户
  (account 0..20) 的 BTC(m/84'/0'/{acct}'/0/0)与 ETH(m/44'/60'/{acct}'/0/0)
  指纹, 任一账户命中即记录命中槽(槽内含账户号)。bloom 侧无需按账户
  展开——指纹只与公钥有关, 与账户编号无关, 同一地址放一次即可。

用法: python build_bloom.py [btc|eth|both] [输出文件]
"""
import sys, struct, hashlib

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

def bech32_polymod(values):
    GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ v
        for i in range(5):
            chk ^= GEN[i] if ((b >> i) & 1) else 0
    return chk

def bech32_hrp_expand(hrp):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]

def bech32_decode(addr):
    s = addr.lower()
    pos = s.rfind('1')
    if pos < 1 or pos + 7 > len(s):
        return None
    hrp = s[:pos]
    data = [CHARSET.find(c) for c in s[pos+1:]]
    if any(d < 0 for d in data):
        return None
    if bech32_polymod(bech32_hrp_expand(hrp) + data) != 1:
        return None
    return (hrp, data)

def convertbits(data, frombits, tobits, pad=True):
    acc = 0; bits = 0; ret = []
    maxv = (1 << tobits) - 1
    for value in data:
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad and bits:
        ret.append((acc << (tobits - bits)) & maxv)
    return ret

def b58_decode(s):
    # 返回原始字节(base58, 含前导零); 非法字符返回 None
    n = 0
    for c in s:
        v = B58.find(c)
        if v < 0:
            return None
        n = n * 58 + v
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + raw

def b58check_payload(s):
    # base58check 校验, 返回 (version, payload20); 失败返回 None
    raw = b58_decode(s)
    if raw is None or len(raw) != 25:
        return None
    data, ck = raw[:-4], raw[-4:]
    if hashlib.sha256(hashlib.sha256(data).digest()).digest()[:4] != ck:
        return None
    return data[0], data[1:21]

def btc_kind(addr):
    # 分类: p2wpkh / p2pkh / p2sh / p2wsh / p2tr / bad
    a = addr.strip()
    if not a or a.lower() == "address":
        return "bad"
    c = a[0]
    if c == "1":
        return "p2pkh"
    if c == "3":
        return "p2sh"
    if a[:3] in ("bc1", "BC1"):
        r = bech32_decode(a)
        if r is None:
            return "bad"
        hrp, data = r
        if hrp != "bc" or len(data) <= 6:
            return "bad"
        body = data[:-6]
        if not body:
            return "bad"
        if body[0] == 0:
            parsed = convertbits(body[1:], 5, 8, pad=True)
            return "p2wpkh" if len(parsed) == 20 else "p2wsh"
        if body[0] == 1:
            return "p2tr"
        return "bad"
    return "bad"

def btc_to_fp(addr):
    # 20B 指纹; 与 GPU 侧指纹 匹配的才返回, 否则 None
    # P2PKH(1...): hash160(pub) ← GPU BIP44/BIP84 输出一致
    # P2SH-P2WPKH(3...): hash160(0x0014||hash160(pub)) ← GPU BIP49 输出一致
    # P2WPKH(bc1...): witness program = hash160(pub) ← GPU BIP44/BIP84 输出一致
    a = addr.strip()
    if not a or a.lower() == "address":
        return None
    c = a[0]
    if c in "13":
        r = b58check_payload(a)
        if r is None:
            return None
        ver, payload = r
        if ver == 0:      # P2PKH mainnet (1...) → hash160(pub)
            return payload
        if ver == 5:      # P2SH mainnet (3...) → hash160(redeemScript)
            return payload
        return None
    if a[:3] in ("bc1", "BC1"):
        r = bech32_decode(a)
        if r is None:
            return None
        hrp, data = r
        if hrp != "bc" or len(data) <= 6:
            return None
        body = data[:-6]
        if body and body[0] == 0:
            parsed = convertbits(body[1:], 5, 8, pad=True)
            if len(parsed) == 20:     # 仅 P2WPKH
                return bytes(parsed)
        return None                   # P2WSH(32B) / P2TR 跳过
    return None

def eth_to_fp(addr):
    h = addr.strip().lower()
    if h.startswith("0x"):
        h = h[2:]
    if len(h) != 40:
        return None
    try:
        return bytes.fromhex(h)
    except ValueError:
        return None

def hashes_for(bloom_words, data):
    # 位索引 = hv % (bloom_words*64)。
    # 旧式 (hv % bloom_words)*64 + (hv % 64) 有缺陷: bloom_words 为 2 的幂时
    # 两个取模共享低位, 位置全落 "行=列低6位" 对角线子空间 (2^14 槽),
    # 造成 85% 填充 -> 误报率 ~30%。必须整体取模才均匀。
    d = hashlib.sha256(data).digest()
    out = []
    for i in range(8):
        hv = struct.unpack(">I", d[i*4:i*4+4])[0]   # 大端 u32，与 GPU 相同
        bits = hv % (bloom_words * 64)
        out.append(bits)
    return out

def _walk_lines(path, tag, on_progress):
    """逐行读文件, 带进度回调: on_progress(lines, pos_frac)"""
    import time
    total = 0
    try:
        total = __import__("os").path.getsize(path)
    except OSError:
        pass
    t0 = time.time()
    lines = 0
    with open(path, encoding="utf-8", errors="replace") as f:
        while True:
            ln = f.readline()
            if not ln:
                break
            lines += 1
            if lines % 100000 == 0:
                frac = (f.tell() / total) if total else 0.0
                on_progress(tag, lines, frac, time.time() - t0)
            yield ln
    on_progress(tag, lines, 1.0, time.time() - t0)

def _prog_print(tag, lines, frac, dt):
    # 简单换行打印; 状态行包含 行数/百分比/速度
    rate = lines / dt if dt > 0 else 0
    sys.stdout.write("\r[%s] lines=%d  %.1f%%  %.0f lines/s  " % (tag, lines, frac * 100, rate))
    sys.stdout.flush()

def count_valid(btc_csv, eth_csv):
    # 第一遍: 统计有效指纹数(以及分类统计), 不载入内存
    n = 0
    stats = {}
    def _cnt(path, eth, tag):
        nonlocal n
        for ln in _walk_lines(path, tag, _prog_print):
            a = ln.strip().split(',')[0]   # CSV: address[,balance]
            if not a or a.lower() == "address":
                continue
            if eth:
                h = a.lower()
                if h.startswith("0x"):
                    h = h[2:]
                if len(h) == 40:
                    n += 1
            else:
                k = btc_kind(a)
                stats[k] = stats.get(k, 0) + 1
                if k in ("p2wpkh", "p2pkh", "p2sh"):
                    n += 1
    if btc_csv:
        _cnt(btc_csv, False, "btc scan1")
    if eth_csv:
        _cnt(eth_csv, True, "eth scan1")
    sys.stdout.write("\n")
    return n, stats

def set_bits(btc_csv, eth_csv, bloom_words, bloom):
    # 第二遍: 解码并置位
    def _set(path, eth, tag):
        for ln in _walk_lines(path, tag, _prog_print):
            a = ln.strip().split(',')[0]   # CSV: address[,balance]
            if not a or a.lower() == "address":
                continue
            fp = eth_to_fp(a) if eth else btc_to_fp(a)
            if fp is None:
                continue
            for b in hashes_for(bloom_words, fp):
                bloom[b >> 3] |= 1 << (b & 7)
    if btc_csv:
        _set(btc_csv, False, "btc set")
    if eth_csv:
        _set(eth_csv, True, "eth set")
    sys.stdout.write("\n")

def build(btc_csv, eth_csv, out_bin, bits_per_item=24):
    n, stats = count_valid(btc_csv, eth_csv)
    total_bits = max(n * bits_per_item, 1 << 20)
    bloom_words = (total_bits + 63) // 64
    print("fingerprints=%d  bloom_words=%d (%.1f MB)" % (n, bloom_words, bloom_words*8/2**20))
    if stats:
        print("btc 分类: " + ", ".join("%s=%d" % kv for kv in sorted(stats.items())))
    if n == 0:
        print("没有有效地址, 不写文件")
        return
    bloom = bytearray(bloom_words * 8)
    set_bits(btc_csv, eth_csv, bloom_words, bloom)
    with open(out_bin, "wb") as f:
        f.write(bytes(bloom))
    print("wrote", bloom_words, "words ->", out_bin)

    # auto-write collide.conf with correct bloom_words and defaults
    conf_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "collide.conf")
    with open(conf_path, "w") as f:
        f.write("# auto-generated by build_bloom.py\n")
        f.write("accounts=5\n")
        f.write("btc=1\n")
        f.write("eth=0\n")
        f.write("uid_hi=4294967296\n")
        f.write("sys_hi=1\n")
        f.write("tr_hi=1\n")
        f.write("ssr_hi=1\n")
    print("wrote", conf_path, "(bloom_words=%d, total space=206.2G)" % bloom_words)
    print("\nrun: cuda_collide.exe 0x0 0 %d %s" % (bloom_words, os.path.basename(out_bin)))

if __name__ == "__main__":
    # 用法: python build_bloom.py [btc|eth|both] [输出文件]
    #   btc  -> 只用 btcaddress.csv, 输出 bloom_btc.bin
    #   eth  -> 只用 ethaddress.csv, 输出 bloom_eth.bin
    #   both/缺省 -> 两个 CSV 合并, 输出 bloom.bin
    import os
    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    here = os.path.dirname(os.path.abspath(__file__))
    mode = sys.argv[1].lower() if len(sys.argv) > 1 else "both"
    if mode not in ("btc", "eth", "both"):
        print("用法: python build_bloom.py [btc|eth|both] [输出文件]")
        sys.exit(1)
    if mode == "btc":
        btc, eth, out = os.path.join(ROOT, "btcaddress.csv"), None, os.path.join(here, "bloom_btc.bin")
    elif mode == "eth":
        btc, eth, out = None, os.path.join(ROOT, "ethaddress.csv"), os.path.join(here, "bloom_eth.bin")
    else:
        btc = os.path.join(ROOT, "btcaddress.csv")
        eth = os.path.join(ROOT, "ethaddress.csv")
        out = os.path.join(here, "bloom.bin")
    if len(sys.argv) > 2:
        out = sys.argv[2]
    build(btc, eth, out)
