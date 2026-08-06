#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""creatrun.py — Generate N distributed scan scripts from collide.conf.
Usage: python creatrun.py -f 10 [-b bloom_btc.bin] [-o output_dir]
  -f N      : split into N fragments (N machines)
  -b BLOOM  : bloom file path (default: bloom_btc.bin in script dir)
  -o DIR    : output directory (default: runs/)

Each output script is self-contained Python.  Copy the script + cuda_collide
binary + bloom file + collide.conf to each machine and run:

    python run_000_xxx.py          # full scan
    python run_000_xxx.py 1000000  # test: only N candidates
"""
import os, sys, argparse

HERE = os.path.dirname(os.path.abspath(__file__))
COMBO_MUL = 48  # 6D: path(3) x nwords(2) x off(8)


def load_conf(path):
    cfg = {
        'accounts': 5, 'btc': 1, 'eth': 0,
        'uid_hi': 4294967296, 'sys_hi': 1, 'tr_hi': 1, 'ssr_hi': 1,
    }
    if not os.path.exists(path):
        return cfg
    with open(path) as f:
        for ln in f:
            ln = ln.strip()
            if not ln or ln.startswith('#'):
                continue
            if '=' not in ln:
                continue
            k, v = ln.split('=', 1)
            k, v = k.strip(), v.strip()
            if k in cfg:
                cfg[k] = int(v)
    return cfg


TEMPLATE = r"""#!/usr/bin/env python3
# chunk $I/$FRAGMENTS -- machine $M
import sys, os, subprocess, json, re, socket, time

LO    = $LO
COUNT = $COUNT
WORDS = $WORDS
EXE   = "cuda_collide"
BLOOM = "$BLOOM_NAME"
CONF  = "collide.conf"
TAG   = "$TAG"
ODIR  = "hits_full"

POST_URL = os.environ.get("POST_URL", "")
MACHINE  = os.environ.get("MACHINE", socket.gethostname())

BATCH_RE = re.compile(
    r"batch 0x([0-9a-fA-F]+): scan (\\d+) in ([\\d.]+)s \\((\\d+)\\/s\\)"
    r"  hit-possible=(\\d+) dropped=(\\d+) slots=(\\d+)"
)

def post_batch(lo, count, secs, rate, hp, dropped, slots):
    if not POST_URL:
        return
    data = {
        "machine": MACHINE,
        "tag": TAG,
        "batch_lo": lo,
        "batch_count": int(count),
        "scan_time_s": float(secs),
        "rate_cands_per_s": int(rate),
        "hit_possible": int(hp),
        "dropped": int(dropped),
        "slots": int(slots),
    }
    try:
        req = __import__("urllib.request")
        body = json.dumps(data).encode()
        r = req.Request(POST_URL, data=body, headers={"Content-Type":"application/json"})
        req.urlopen(r, timeout=10)
    except Exception as e:
        print("post failed:", e, file=sys.stderr)

def main():
    bn = EXE + (".exe" if os.name == "nt" else "")
    if os.path.isfile("./" + bn):
        bn = "./" + bn
    if not os.path.isfile(bn):
        sys.exit("ERROR: {} not found".format(bn))
    if not os.path.isfile(BLOOM):
        sys.exit("ERROR: {} not found".format(BLOOM))
    if not os.path.isfile(CONF):
        sys.exit("ERROR: {} not found".format(CONF))

    os.makedirs(ODIR, exist_ok=True)
    fname = os.path.join(ODIR, "{}.txt".format(TAG))

    if os.path.isfile(fname):
        with open(fname) as fh:
            if any(l.startswith("DONE:") for l in fh):
                print("skip {} (already done)".format(TAG))
                return

    test = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    cnt = test if test else COUNT
    if test:
        print("TEST MODE: {} candidates".format(test))

    cmd = [bn, "0x{}".format(TAG), str(cnt), str(WORDS), BLOOM]
    print("running: {}".format(" ".join(cmd)))
    with open(fname, "wb", buffering=0) as f:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        buf = b""
        for data in iter(lambda: p.stdout.read1(65536), b""):
            f.write(data)
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()
            # detect batch lines and POST
            buf += data
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                m = BATCH_RE.search(line.decode(errors="replace"))
                if m:
                    post_batch(m.group(1), m.group(2), m.group(3),
                               m.group(4), m.group(5), m.group(6), m.group(7))
        p.wait()

    with open(fname) as fh:
        content = fh.read()
        if not any(l.startswith("DONE:") for l in content.split("\n")):
            sys.exit("FAIL {} -- no DONE line in output".format(TAG))
    print("done {} -> {}".format(TAG, fname))

if __name__ == "__main__":
    main()
"""


def fill_template(**kw):
    s = TEMPLATE
    for k, v in kw.items():
        s = s.replace("$" + k, str(v))
    return s


def main():
    p = argparse.ArgumentParser(description='Generate distributed scan scripts')
    p.add_argument('-f', '--fragments', type=int, required=True,
                   help='number of fragments (= number of machines)')
    p.add_argument('-b', '--bloom', default=os.path.join(HERE, 'bloom_btc.bin'),
                   help='bloom file path')
    p.add_argument('-o', '--outdir', default=os.path.join(HERE, 'runs'),
                   help='output directory')
    args = p.parse_args()

    cfg = load_conf(os.path.join(HERE, 'collide.conf'))
    total = (cfg['uid_hi'] * cfg['sys_hi'] * cfg['tr_hi'] * cfg['ssr_hi']
             * COMBO_MUL)

    bloom_name = os.path.basename(args.bloom)
    bloom_size = os.path.getsize(args.bloom) if os.path.exists(args.bloom) else 0
    bloom_words = bloom_size // 8 if bloom_size else 11730812

    chunk = (total + args.fragments - 1) // args.fragments

    os.makedirs(args.outdir, exist_ok=True)

    # manifest
    with open(os.path.join(args.outdir, 'manifest.txt'), 'w') as mf:
        mf.write(f"total_space = {total}  ({total/1e9:.1f}G)\n")
        mf.write(f"fragments  = {args.fragments}\n")
        mf.write(f"chunk_size = {chunk}  ({chunk/1e9:.1f}G)\n")
        mf.write(f"bloom      = {bloom_name}  ({bloom_words} words)\n\n")
        for i in range(args.fragments):
            lo = i * chunk
            cnt = min(chunk, total - lo)
            mf.write(f"chunk {i:3d}:  idx_lo=0x{lo:016x}  idx_count={cnt}\n")

    for i in range(args.fragments):
        lo = i * chunk
        cnt = min(chunk, total - lo)
        tag = f"{lo:016x}"

        fname = os.path.join(args.outdir, f'run_{i:03d}_{tag}.py')
        content = fill_template(
            I=i, FRAGMENTS=args.fragments, M=i+1,
            LO=lo, COUNT=cnt, WORDS=bloom_words,
            BLOOM_NAME=bloom_name, TAG=tag,
        )
        with open(fname, 'w') as f:
            f.write(content)
        print(f"  wrote {fname}")

    print(f"\n{args.fragments} scripts in {args.outdir}/")
    print(f"Copy one .py + cuda_collide + {bloom_name} + collide.conf to each machine")
    print(f"Run:  python run_XXX.py         # full scan")
    print(f"      python run_XXX.py 1000000  # test mode")


if __name__ == '__main__':
    main()
