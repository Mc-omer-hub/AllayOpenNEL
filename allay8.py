#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""allay8.py - AllayOpenNEL 8.0.0 脱壳 / 补丁工具（单文件）

背景
----
AllayOpenNEL 8.0.0 是 PyInstaller 6.x onefile 打包的 PySide6 程序，
外面套了一层 Themida（.themida / .boot，IAT 虚拟化 + 全文件完整性校验）。
真实业务逻辑全部在文件尾的 CArchive（明文，约 98.5 MB）里的 Python 3.14 字节码。

Themida 校验整个文件的哈希，所以直接改 CArchive 会弹 "File corrupted!"。
但 PyInstaller 的 bootloader 只是一个标准开源组件，可以用官方同格式的
bootloader 替换掉被虚拟化的那个，再把原 CArchive 原样挂回去 —— 得到一个
无壳、不校验自身、可以任意修改的 exe。

本工具做四件事：
    1. unpack   解析 CArchive / PYZ，落地全部载荷
    2. host     用 PyInstaller 生成一个（windowed + requireAdministrator）的宿主
    3. rebuild  宿主 PE 映像 + 原 CArchive = 无壳 exe
    4. patch    替换 PYZ 里的授权判定与界面函数，产出定制版

依赖
----
CPython 3.14（样本字节码是 3.14，marshal 必须同版本才能读写）。
只用内置模块：sys / os / marshal / zlib / types，无需 pip install。

用法
----
    python allay8.py all   AllayOpenNEL.exe -o AllayOpenNEL.cracked.exe
    python allay8.py unpack AllayOpenNEL.exe
    python allay8.py host
    python allay8.py rebuild AllayOpenNEL.exe -H allay_host.exe -o unpacked.exe
    python allay8.py patch -i payload/PYZ.pyz -o PYZ.custom.pyz
    python allay8.py dump
"""

import marshal
import os
import sys
import types
import zlib

MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"
COOKIE_SIZE = 88

# ---------------------------------------------------------------- 小工具


def u32(buf, off):
    return int.from_bytes(buf[off:off + 4], "big")


def p32(value):
    return int(value).to_bytes(4, "big")


def log(msg=""):
    sys.stdout.write(str(msg) + "\n")
    sys.stdout.flush()


def read_file(path):
    with open(path, "rb") as f:
        return f.read()


def write_file(path, data):
    parent = os.path.dirname(os.path.abspath(path))
    if parent and not os.path.isdir(parent):
        os.makedirs(parent)
    with open(path, "wb") as f:
        f.write(data)


def die(msg):
    log("[-] " + msg)
    raise SystemExit(1)


# ---------------------------------------------------------------- CArchive 解析


def parse_toc(data):
    """返回 (base, entries, cookie) —— entries 为 dict 列表。"""
    ci = data.rfind(MAGIC)
    if ci < 0:
        die("没找到 PyInstaller 的 MEI cookie（不是 onefile 包，或已被加密）")
    if len(data) - ci != COOKIE_SIZE:
        die("cookie 不在文件末尾（距离 EOF %d 字节）" % (len(data) - ci))

    pkg_len = u32(data, ci + 8)
    toc_off = u32(data, ci + 12)
    toc_len = u32(data, ci + 16)
    pyvers = u32(data, ci + 20)
    pylib = data[ci + 24:ci + 88].rstrip(b"\x00")

    base = len(data) - pkg_len
    toc_start = ci - toc_len
    if base + toc_off != toc_start:
        die("TOC 偏移自检失败：base+toc_off=%d toc_start=%d" % (base + toc_off, toc_start))

    entries = []
    pos = toc_start
    while pos < ci:
        entry_len = u32(data, pos)
        if entry_len < 20 or entry_len > 65536:
            die("TOC 条目长度异常：%d @0x%X" % (entry_len, pos))
        rec = {
            "pos": pos,
            "entry_len": entry_len,
            "offset": u32(data, pos + 4),
            "dlen": u32(data, pos + 8),
            "ulen": u32(data, pos + 12),
            "flag": data[pos + 16],
            "type": chr(data[pos + 17]),
        }
        body = data[pos + 17:pos + entry_len]
        nul = body.find(b"\x00")
        rec["name"] = body[:nul][1:].decode("utf-8", "replace")
        entries.append(rec)
        pos += entry_len

    cookie = {
        "pos": ci,
        "pkg_len": pkg_len,
        "toc_off": toc_off,
        "toc_len": toc_len,
        "pyvers": pyvers,
        "pylib": pylib.decode("latin1"),
    }
    return base, entries, cookie


def extract_entry(data, base, rec):
    raw = data[base + rec["offset"]:base + rec["offset"] + rec["dlen"]]
    if rec["flag"] == 0:
        return raw
    try:
        return zlib.decompress(raw)
    except Exception:
        return raw


# ---------------------------------------------------------------- PYZ 解析


def parse_pyz(blob):
    """返回 (header_bytes, items)，items 为 [name, ispkg, raw_compressed, uncompressed]。"""
    if blob[:4] != b"PYZ\x00":
        die("不是 PYZ 归档")
    toc_off = u32(blob, 8)
    toc = marshal.loads(blob[toc_off:])
    data_start = toc[0][1][1] if toc else 17

    items = []
    for name, (ispkg, off, ln) in toc:
        comp = blob[off:off + ln]
        items.append([name, ispkg, comp, (zlib.decompress(comp) if ln else b"")])
    return blob[:data_start], items


def build_pyz(header, items):
    """按绝对偏移重建 PYZ：header + data + marshal(TOC)。"""
    data_start = len(header)
    body = bytearray()
    toc = []
    off = data_start
    for name, ispkg, comp, _ in items:
        toc.append((name, (ispkg, off, len(comp))))
        body += comp
        off += len(comp)

    toc_blob = marshal.dumps(toc)
    new_toc_off = data_start + len(body)
    head = bytearray(header)
    head[8:12] = p32(new_toc_off)
    return bytes(head) + bytes(body) + toc_blob


# ---------------------------------------------------------------- 补丁源码
# 这些片段用当前解释器（3.14）现场编译，替换 PYZ 里同名 code object。

GATE_SRC = '''
def fetch_gate():
    return ('allowed', '公益运行中')
'''

LOGIN_SRC = r'''
def _local_account_session(name=None):
    from ..core.auth.account_api import AccountSession
    user = (name or '').strip() or FIXED_ACCOUNT
    return AccountSession(LOCAL_TOKEN, user, 4102444800000, 4102444800000,
                          {'username': user, 'source': 'local-fixed'})


class LoginView:
    def showEvent(self, event):
        super().showEvent(event)
        try:
            self.account.setReadOnly(False)
            self.password.setReadOnly(False)
            try:
                self.auto_login.setChecked(False)
                self.remember.setChecked(False)
            except Exception:
                pass
            self.account.clear()
            self.password.clear()
            self.account.setFocus()
        except Exception:
            pass
        if not self._gate_started:
            self._start_gate_check()

    def _set_form_enabled(self, enabled):
        self.login_btn.setEnabled(True)
        self.account.setEnabled(True)
        self.password.setEnabled(True)
        try:
            self.login_btn.setDefault(True)
        except Exception:
            pass

    def _on_gate_result(self, state, detail):
        self._gate_state = state
        if state == 'allowed':
            try:
                self.gate_status.setText('Mc_comer 已经完成破解')
            except Exception:
                pass
            self._set_form_enabled(True)
            try:
                self.retry_btn.hide()
            except Exception:
                pass
            return None
        self._set_form_enabled(False)
        text = detail or GATE_ENDED_TEXT
        try:
            self.gate_status.setText(text)
            self.retry_btn.show()
            embedded_alert(self.window(), '公益已结束', text,
                           '请前往B站幻方者获取最新版本。', True)
        except Exception:
            pass
        return None

    def _try_login(self, force=False):
        if self._login_busy:
            return None
        if self._state is None:
            self._show_error('登录状态未初始化，请重启程序')
            return None
        name = ''
        pwd = ''
        try:
            name = (self.account.text() or '').strip()
            pwd = self.password.text() or ''
        except Exception:
            pass
        if not name:
            try:
                self.gate_status.setText('请输入任意账号密码，然后点击「登录」')
                self.account.setFocus()
            except Exception:
                pass
            return None
        self._login_busy = True
        self._pending_username = name
        self._pending_password = pwd or FIXED_PASSWORD
        self._set_form_enabled(False)
        try:
            self.gate_status.setText('正在进入…')
            self._show_error('')
        except Exception:
            pass
        try:
            session = _local_account_session(self._pending_username)
        except Exception as exc:
            self._auth_bridge.done.emit(False, str(exc), None)
            return None
        self._auth_bridge.done.emit(True, '登录成功', session)
        return None
'''

PAGES_SRC = '''
class HomePage:
    def _build_account_header(self):
        card = Card()
        row = QHBoxLayout()
        row.setSpacing(12)
        avatar = QLabel(chr(59259))
        avatar.setObjectName('HomeAvatar')
        avatar.setAlignment(Qt.AlignCenter)
        avatar.setFixedSize(48, 48)
        avatar.setFont(QFont('Segoe Fluent Icons', 20))
        row.addWidget(avatar)
        info = QVBoxLayout()
        info.setSpacing(3)
        self.user_name = QLabel('未登录')
        self.user_name.setObjectName('HomeUserName')
        self.user_sub = QLabel('登录后可查看账号与授权状态')
        self.user_sub.setObjectName('HomeUserSub')
        info.addWidget(self.user_name)
        info.addWidget(self.user_sub)
        row.addLayout(info, 1)
        refresh = QPushButton('刷新')
        refresh.setObjectName('Secondary')
        refresh.setFixedHeight(32)
        refresh.clicked.connect(self._refresh_all)
        row.addWidget(refresh)
        card.body.addLayout(row)
        return card

    def _build_notice_section(self):
        self.notice_card = Card()
        self.notice_card.body.addWidget(CardHeader('E7BA', 'Mc_comer 已经完成破解'))
        self.notice_label = QLabel('本地授权已解除 · 无需网络 · 任意账号可登录')
        self.notice_label.setObjectName('HomeNoticeHint')
        self.notice_label.setWordWrap(True)
        self.notice_card.body.addWidget(self.notice_label)
        return self.notice_card

    def _load_notice(self):
        self._on_notice('')

    def _on_notice(self, content):
        self._notice_loading = False
        self._notice_loaded = True
        try:
            self.notice_label.setText('本地授权已解除 · 无需网络 · 任意账号可登录')
        except Exception:
            pass
'''

WIDGETS_SRC = '''
def embedded_about(parent):
    dlg = EmbeddedModal(parent)
    dlg.setFixedWidth(460)
    layout = QVBoxLayout(dlg.card)
    layout.setContentsMargins(26, 24, 26, 20)
    layout.setSpacing(14)
    title = QLabel('Mc_comer 已经完成破解')
    title.setObjectName('DialogTitle')
    title.setWordWrap(True)
    layout.addWidget(title)
    hint = QLabel('本地授权已解除 · 无需网络 · 任意账号可登录')
    hint.setObjectName('Hint')
    hint.setWordWrap(True)
    layout.addWidget(hint)
    layout.addStretch(1)
    btn = QPushButton('关闭')
    btn.setObjectName('Primary')
    btn.clicked.connect(dlg.accept)
    row = QHBoxLayout()
    row.addStretch(1)
    row.addWidget(btn)
    layout.addLayout(row)
    dlg.exec()
'''

PATCHES = {
    "opennel.core.remote_gate": ("remote_gate", GATE_SRC),
    "opennel.ui.login": ("login", LOGIN_SRC),
    "opennel.ui.pages": ("pages", PAGES_SRC),
    "opennel.ui.widgets": ("widgets", WIDGETS_SRC),
}

# 只替换函数体（CO_OPTIMIZED），不碰 class body —— 否则会把整个类替换掉，
# 类里其余方法全部丢失，启动直接 NameError。
CO_OPTIMIZED = 0x0001


def collect_functions(src, filename):
    tree = compile(src, filename, "exec")
    out = {}

    def walk(code):
        if code.co_flags & CO_OPTIMIZED:
            out[code.co_qualname] = code
        for const in code.co_consts:
            if isinstance(const, types.CodeType):
                walk(const)

    walk(tree)
    return out


def replace_functions(code, mapping, hits):
    consts = list(code.co_consts)
    changed = False
    for i, const in enumerate(consts):
        if not isinstance(const, types.CodeType):
            continue
        if const.co_qualname in mapping:
            consts[i] = mapping[const.co_qualname]
            hits.append(const.co_qualname)
            changed = True
        else:
            sub = replace_functions(const, mapping, hits)
            if sub is not const:
                consts[i] = sub
                changed = True
    return code.replace(co_consts=tuple(consts)) if changed else code


# ---------------------------------------------------------------- 命令实现


def cmd_unpack(sample, outdir="payload"):
    data = read_file(sample)
    base, entries, cookie = parse_toc(data)

    log("[*] 样本      : %s (%d 字节)" % (os.path.basename(sample), len(data)))
    log("[*] CArchive  : base=0x%X, %d 条目" % (base, len(entries)))
    log("[*] pyvers    : %d, pylib=%s" % (cookie["pyvers"], cookie["pylib"]))

    kinds = {}
    for rec in entries:
        kinds[rec["type"]] = kinds.get(rec["type"], 0) + 1
    log("[*] 类型统计  : %s" % kinds)

    if not os.path.isdir(outdir):
        os.makedirs(outdir)
    for rec in entries:
        content = extract_entry(data, base, rec)
        dest = os.path.join(outdir, rec["name"].replace("\\", os.sep).replace("/", os.sep))
        write_file(dest, content)

    log("[+] 已解出 %d 个条目 -> %s/" % (len(entries), outdir))
    pyz_path = os.path.join(outdir, "PYZ.pyz")
    if os.path.exists(pyz_path):
        _, items = parse_pyz(read_file(pyz_path))
        mods = [i[0] for i in items if i[0].startswith("opennel")]
        log("[+] PYZ       : %d 个模块，其中 opennel* %d 个" % (len(items), len(mods)))
    return outdir


def cmd_patch(pyz_in, pyz_out):
    raw = read_file(pyz_in)
    header, items = parse_pyz(raw)
    log("[*] PYZ       : %d 字节, %d 模块" % (len(raw), len(items)))

    by_name = {it[0]: it for it in items}
    for mod_name, (filename, src) in PATCHES.items():
        item = by_name.get(mod_name)
        if item is None:
            die("PYZ 里没有模块 %s" % mod_name)
        mapping = collect_functions(src, "opennel/%s.py" % filename)
        hits = []
        code = replace_functions(marshal.loads(item[3]), mapping, hits)
        blob = marshal.dumps(code)
        item[2] = zlib.compress(blob, 9)
        item[3] = blob
        log("[+] %-28s 替换 %d: %s" % (mod_name, len(hits), hits))
        if not hits:
            die("%s 里没有命中任何函数" % mod_name)

    out = build_pyz(header, items)
    write_file(pyz_out, out)
    log("[+] 补丁 PYZ  : %d -> %d 字节 (%+d)" % (len(raw), len(out), len(out) - len(raw)))
    return out


def cmd_host(out="allay_host.exe", workdir="host_build"):
    """用 PyInstaller 打一个 windowed + requireAdministrator 的最小宿主。"""
    stub = os.path.join(os.path.dirname(os.path.abspath(__file__)), "host_stub.py")
    if not os.path.exists(stub):
        write_file(stub, "import sys\n\nif __name__ == '__main__':\n    pass\n")
    cmd = ('"{py}" -m PyInstaller --noconfirm --onefile --windowed --uac-admin '
           '--name allay_host --distpath "{wd}\\dist" --workpath "{wd}\\work" '
           '--specpath "{wd}" "{stub}"').format(
        py=sys.executable, wd=os.path.abspath(workdir), stub=stub)
    log("[*] 生成宿主：%s" % cmd)
    rc = os.system(cmd)
    if rc != 0:
        die("PyInstaller 失败（先 pip install pyinstaller），或手动执行上面的命令")
    built = os.path.join(workdir, "dist", "allay_host.exe")
    if not os.path.exists(built):
        die("宿主没有生成：%s" % built)
    if os.path.abspath(built) != os.path.abspath(out):
        write_file(out, read_file(built))
    log("[+] 宿主      : %s (%d 字节)" % (out, os.path.getsize(out)))
    return out


def cmd_rebuild(sample, host, out="unpacked.exe"):
    """宿主 PE 映像 + 原 CArchive = 无壳 exe。"""
    orig = read_file(sample)
    host_data = read_file(host)

    h_base, h_entries, h_cookie = parse_toc(host_data)
    o_base, o_entries, o_cookie = parse_toc(orig)

    if not (h_cookie["pyvers"] == o_cookie["pyvers"] and h_cookie["pylib"] == o_cookie["pylib"]):
        log("[!] 注意：宿主 pyvers=%d/%s，样本 pyvers=%d/%s"
            % (h_cookie["pyvers"], h_cookie["pylib"], o_cookie["pyvers"], o_cookie["pylib"]))
        log("    重组时会保留样本的值，通常没问题（bootloader 通过 cookie 决定加载哪个 python）")

    pe_part = host_data[:h_base]
    carchive = bytearray(orig[o_base:])

    # cookie 的 pkg_len = CArchive 自身长度（相对文件尾）
    carchive[-COOKIE_SIZE + 8:-COOKIE_SIZE + 12] = p32(len(carchive))

    out_data = pe_part + bytes(carchive)
    write_file(out, out_data)

    log("[*] 宿主映像  : %d 字节" % len(pe_part))
    log("[*] CArchive  : %d 字节（原样）" % len(carchive))
    log("[+] 无壳 exe  : %s (%d 字节, %.1f MB)" % (out, len(out_data), len(out_data) / 1048576))

    # 自检
    _, _, c = parse_toc(out_data)
    log("[*] 自检      : pkg_len=%d toc_off=%d pyvers=%d pylib=%s"
        % (c["pkg_len"], c["toc_off"], c["pyvers"], c["pylib"]))
    return out


def cmd_repack(src_exe, new_pyz, out_exe):
    """把新的 PYZ 写回 CArchive（无壳 exe 上使用；有壳会被 Themida 拦）。"""
    data = bytearray(read_file(src_exe))
    base, entries, cookie = parse_toc(data)

    pyz_rec = None
    for rec in entries:
        if rec["name"] == "PYZ.pyz":
            pyz_rec = rec
            break
    if pyz_rec is None:
        die("CArchive 里没有 PYZ.pyz")

    pyz_abs = base + pyz_rec["offset"]
    toc_start = cookie["pos"] - cookie["toc_len"]

    new_blob = read_file(new_pyz)
    new_toc_start = pyz_abs + len(new_blob)
    new_toc_off = new_toc_start - base
    new_pkg_len = new_toc_off + cookie["toc_len"] + COOKIE_SIZE

    out = bytearray()
    out += data[:pyz_abs]
    out += new_blob

    toc_blob = bytearray(data[toc_start:cookie["pos"]])
    rel = pyz_rec["pos"] - toc_start
    toc_blob[rel + 8:rel + 12] = p32(len(new_blob))
    toc_blob[rel + 12:rel + 16] = p32(len(new_blob))
    out += toc_blob

    new_cookie = bytearray(data[cookie["pos"]:cookie["pos"] + COOKIE_SIZE])
    new_cookie[8:12] = p32(new_pkg_len)
    new_cookie[12:16] = p32(new_toc_off)
    out += new_cookie

    write_file(out_exe, out)
    log("[+] 已写回    : %s (%d 字节, %+d)" % (out_exe, len(out), len(out) - len(data)))
    return out_exe


def cmd_dump(payload_dir="payload", outdir="report"):
    """把 opennel* 模块反汇编出来（需要 dis，标准库）。"""
    try:
        import dis
        import io
    except Exception:
        die("当前解释器没有 dis 模块")

    pyz_path = os.path.join(payload_dir, "PYZ.pyz")
    if not os.path.exists(pyz_path):
        die("找不到 %s，先跑 unpack" % pyz_path)
    _, items = parse_pyz(read_file(pyz_path))

    if not os.path.isdir(outdir):
        os.makedirs(outdir)
    count = 0
    for name, _, _, blob in items:
        if not name.startswith("opennel") or not blob:
            continue
        code = marshal.loads(blob)
        lines = []
        stack = [(code, "")]
        while stack:
            cur, path = stack.pop()
            lines.append("=" * 70)
            lines.append("CODE %s  (qualname=%s, args=%r)"
                         % (path or "<module>", cur.co_qualname,
                            cur.co_varnames[:cur.co_argcount]))
            if cur.co_consts:
                lines.append("CONSTS: %r" % (cur.co_consts,))
            buf = io.StringIO()
            try:
                dis.dis(cur, file=buf, depth=0)
            except Exception as exc:
                buf.write("<dis failed: %r>" % (exc,))
            lines.append(buf.getvalue())
            for const in cur.co_consts:
                if isinstance(const, types.CodeType):
                    stack.append((const, path + "/" + const.co_name))
        write_file(os.path.join(outdir, name + ".dis.txt"), "\n".join(lines).encode("utf-8"))
        count += 1
    log("[+] 反汇编 %d 个模块 -> %s/" % (count, outdir))
    return outdir


def cmd_all(sample, host, out):
    base = os.path.splitext(os.path.basename(sample))[0]
    workroot = base + "_work"
    if not os.path.isdir(workroot):
        os.makedirs(workroot)

    payload = os.path.join(workroot, "payload")
    cmd_unpack(sample, payload)

    if not host:
        host = os.path.join(workroot, "allay_host.exe")
        cmd_host(host, os.path.join(workroot, "host_build"))

    unpacked = os.path.join(workroot, "unpacked.exe")
    cmd_rebuild(sample, host, unpacked)

    patched_pyz = os.path.join(workroot, "PYZ.custom.pyz")
    cmd_patch(os.path.join(payload, "PYZ.pyz"), patched_pyz)

    cmd_repack(unpacked, patched_pyz, out)
    log("")
    log("[+] 完成：%s" % out)
    return out


# ---------------------------------------------------------------- 入口

USAGE = """allay8.py - AllayOpenNEL 8.0.0 脱壳 / 补丁工具

  python allay8.py all     <sample.exe> [-H host.exe] [-o out.exe]
  python allay8.py unpack  <sample.exe> [-o payload]
  python allay8.py host    [-o allay_host.exe]
  python allay8.py rebuild <sample.exe> -H <host.exe> [-o unpacked.exe]
  python allay8.py patch   [-i payload/PYZ.pyz] [-o PYZ.custom.pyz]
  python allay8.py repack  <unpacked.exe> <PYZ.custom.pyz> -o out.exe
  python allay8.py dump    [-i payload] [-o report]
"""


def parse_args(argv):
    if not argv or argv[0] in ("-h", "--help", "help"):
        log(USAGE)
        raise SystemExit(0)
    cmd = argv[0]
    positional = []
    opts = {}
    i = 1
    while i < len(argv):
        token = argv[i]
        if token in ("-o", "--out"):
            opts["out"] = argv[i + 1]
            i += 2
        elif token in ("-i", "--in"):
            opts["in"] = argv[i + 1]
            i += 2
        elif token in ("-H", "--host"):
            opts["host"] = argv[i + 1]
            i += 2
        elif token in ("-p", "--payload"):
            opts["payload"] = argv[i + 1]
            i += 2
        else:
            positional.append(token)
            i += 1
    return cmd, positional, opts


def main():
    cmd, pos, opts = parse_args(sys.argv[1:])

    if sys.version_info[:2] != (3, 14):
        log("[!] 当前 Python %d.%d；样本字节码是 3.14，marshal 必须同版本才能读写。"
            % sys.version_info[:2])
        log("    请用 CPython 3.14 运行本工具。")
        raise SystemExit(2)

    if cmd == "unpack":
        if not pos:
            die("缺少样本路径")
        cmd_unpack(pos[0], opts.get("out", "payload"))
    elif cmd == "patch":
        cmd_patch(opts.get("in", os.path.join("payload", "PYZ.pyz")),
                  opts.get("out", "PYZ.custom.pyz"))
    elif cmd == "host":
        cmd_host(opts.get("out", "allay_host.exe"))
    elif cmd == "rebuild":
        if not pos:
            die("缺少样本路径")
        cmd_rebuild(pos[0], opts.get("host") or die("需要 -H <host.exe>"),
                    opts.get("out", "unpacked.exe"))
    elif cmd == "repack":
        if len(pos) < 2:
            die("用法：repack <unpacked.exe> <PYZ.pyz> -o out.exe")
        cmd_repack(pos[0], pos[1], opts.get("out", "out.exe"))
    elif cmd == "dump":
        cmd_dump(opts.get("payload", "payload"), opts.get("out", "report"))
    elif cmd == "all":
        if not pos:
            die("缺少样本路径")
        cmd_all(pos[0], opts.get("host"), opts.get("out", "AllayOpenNEL.cracked.exe"))
    else:
        log("未知命令：%s\n" % cmd)
        log(USAGE)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
