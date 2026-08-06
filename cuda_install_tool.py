# -*- coding: utf-8 -*-
"""
从 CUDA 本地安装器解包 staging 手工拼装完整 Toolkit（绕过 NVIDIA 安装器：
Nsight Visual Studio 组件依赖损坏的 VS 2026 而拖垮整包）。

用法:
    python cuda_install_tool.py <staging_dir> <dest>
如:
    python cuda_install_tool.py "C:\\windows\\Temp\\e6..." "C:\\Program Files\\NVIDIA GPU Computing Toolkit\\CUDA\\v13.3"
"""
import os
import re
import shutil
import sys

STAGING = sys.argv[1]
DEST = sys.argv[2]

FILE_RE = re.compile(r'<copyFile target="([^"]+)"')
COPYDIR_RE = re.compile(r'<copyDir target="([^"]+)"')


def find_nvi_files(root):
    out = []
    skip = ("nsight", "visual_studio_integration", "cudadevelopment")
    for dirpath, dirnames, files in os.walk(root):
        dirnames[:] = [d for d in dirnames]
        if any(s in dirpath.lower() for s in skip):
            continue
        for f in files:
            if f.lower().endswith(".nvi"):
                out.append(os.path.join(dirpath, f))
    return out


def read_targets(nvi_path):
    with open(nvi_path, "r", encoding="utf-8", errors="replace") as fh:
        txt = fh.read()
    files = list(FILE_RE.findall(txt))
    dirs = list(COPYDIR_RE.findall(txt))
    clean = lambda t: t.replace("/", "\\")
    files = [clean(t) for t in files if not t.startswith("$")]
    dirs = [clean(t) for t in dirs if not t.startswith("$")]
    return files, dirs


def main():
    abs_dest = os.path.normpath(DEST)
    os.makedirs(abs_dest, exist_ok=True)
    nvis = find_nvi_files(STAGING)
    print("nvi 计数:", len(nvis))
    copied = 0
    dirs_copied = 0
    errors = []
    for n in nvis:
        comp_root = os.path.dirname(n)
        files, dirs = read_targets(n)
        for t in files:
            # 源文件位置：comp_root\t 或 comp_root\同名子目录\t
            src = os.path.join(comp_root, t)
            if not os.path.exists(src):
                # 部分组件顶层套一层同名子目录（如 nvcc\nvcc\bin\...）
                basename = os.path.basename(os.path.normpath(comp_root))
                alt = os.path.join(comp_root, basename, t)
                if not os.path.exists(alt):
                    continue
                src = alt
            dst = os.path.join(abs_dest, t)
            try:
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copy2(src, dst)
                copied += 1
            except OSError as e:
                errors.append((n, t, str(e)))
        for t in dirs:
            src = os.path.join(comp_root, t)
            if os.path.isdir(src):
                dst = os.path.join(abs_dest, t)
                try:
                    shutil.copytree(src, dst, dirs_exist_ok=True)
                    dirs_copied += 1
                except OSError as e:
                    errors.append((n, t + "\\DIR", str(e)))
    print("复制文件数:", copied, "目录数:", dirs_copied)
    if errors:
        print("错误:", len(errors))
        for e, t, msg in errors[:30]:
            print("  ", e, t, msg)


if __name__ == "__main__":
    main()