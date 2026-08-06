# -*- coding: utf-8 -*-
"""构建 btcaddress.csv 的指纹精确索引(供 verify_hits.py 排除 bloom 误报)。

把 CSV 中所有有效 BTC 地址(p2wpkh + p2pkh)解码成 20 字节 hash160 指纹,
排序后写入 fp_index.bin(二进制, 20B × N, 约 626MB)。

用法: python build_fp_index.py [csv路径] [输出路径]
默认:  C:\wallet\ColdCard\btcaddress.csv -> 本目录 fp_index.bin
"""
import sys, os, time, struct

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from build_bloom import btc_to_fp, _walk_lines

CSV = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(HERE), 'btcaddress.csv')
OUT = sys.argv[2] if len(sys.argv) > 2 else os.path.join(HERE, 'fp_index.bin')

def main():
    if not os.path.exists(CSV):
        sys.exit('cannot find %s' % CSV)
    print('building fp index from %s ...' % CSV)
    t0 = time.time()
    fps = []
    def on_progress(tag, lines, frac, dt):
        if lines % 500000 == 0:
            print('[%s] lines=%d  %.1f%%  %d fps  %.0fs' % (
                tag, lines, frac * 100, len(fps), dt))
    for ln in _walk_lines(CSV, 'idx', on_progress):
        a = ln.strip().split(',')[0]   # CSV: address[,balance]
        fp = btc_to_fp(a)
        if fp:
            fps.append(fp)
    print('valid fingerprints: %d  (%.0f s)' % (len(fps), time.time() - t0))
    print('sorting ...')
    fps.sort()
    with open(OUT, 'wb') as f:
        f.write(b''.join(fps))
    print('wrote %s (%d MB)' % (OUT, os.path.getsize(OUT) // (1024 * 1024)))

if __name__ == '__main__':
    main()
