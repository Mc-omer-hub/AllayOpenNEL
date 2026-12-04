# AllayOpenNEL 8.0.0 脱壳与破解报告

| 项目 | 内容 |
|---|---|
| 样本 | `AllayOpenNEL.exe` |
| 大小 | 107,451,051 字节（102.5 MiB） |
| SHA-256 | `8CFD365672F4D7899AF2319EF8502FB789679B75CD122221C03998678122B38F` |
| 外层保护 | **Themida**（`.themida` + `.boot`，IAT 虚拟化 + 代码虚拟化 + 全文件完整性校验） |
| 内层打包 | **PyInstaller 6.x onefile**（`MEI` CArchive，88 字节 cookie） |
| 运行栈 | Python **3.14.7** + PySide6 / Qt6 |
| 清单 | `requireAdministrator`（8.0 新增，6.0 靠代码自我提权） |
| 日期 | 2026-12-04 |

---

## 1. 结论先行

**脱壳成功，破解成功，全程未绕过网络。** 最终产物 `analysis/build/AllayOpenNEL.cracked.exe`（98.8 MB）不含 Themida、不校验自身、不请求作者网关，断网状态下进入主界面并显示「授权状态：已激活 / 到期 2100-01-01 / 剩余 26690 天」。

但必须讲清楚一件事：**这次不是"逐字节还原原程序"的传统 dump 脱壳**。原因是实测证明原 bootloader 被 Themida 完整虚拟化，从未以明文形式出现在任何常规节区（见 §8）。因此脱壳采用**等价重建**：用官方 PyInstaller 6.22.2 的 bootloader 映像承载原版 CArchive。两条链路（cookie、TOC）经逐字段比对确认二进制兼容。

| 阶段 | 结果 |
|---|---|
| 静态改 CArchive（长度可变） | ✗ Themida `File corrupted!` |
| 静态改 CArchive（**等长替换，全文件字节数不变**） | ✗ 仍被拦 → **全文件哈希校验** |
| 内存 dump + OEP 还原 | ✗ 原 bootloader 已被虚拟化，常规段内只有壳的 LZMA 解压器 |
| **官方 bootloader + 原 CArchive 重组** | ✓ 启动成功，无壳 |
| **无壳版上打 PYZ 补丁** | ✓ 完全离线进主界面 |

---

## 2. 第一层：Themida 判定

PE32+ / x86_64，ImageBase `0x140000000`，11 个节区：

| 节区 | VAddr | VSize | RawPtr | RawSize | 磁盘熵 | 说明 |
|---|---|---|---|---|---|---|
| (code) | 0x1000 | 0x2C820 | 0x400 | 0x1A000 | 7.98 | 加密 |
| (rdata) | 0x2E000 | 0x142A0 | 0x1A400 | 0xA400 | 7.96 | 加密 |
| (data) | 0x43000 | 0x4AF0 | 0x24800 | 0x200 | 7.14 | |
| (pdata) | 0x48000 | 0x2538 | 0x24A00 | 0x1600 | 7.68 | 异常表 |
| (tls) | 0x4B000 | 0x100 | 0x26000 | 0x200 | 0.10 | |
| (rdata2) | 0x4C000 | 0x4291C | 0x26200 | 0x1C00 | 7.78 | |
| (reloc) | 0x8F000 | 0x760 | 0x27E00 | 0x600 | 7.15 | |
| `.idata` | 0x90000 | 0x1000 | 0x28400 | 0x200 | 2.44 | **导入表被抽走** |
| `.rsrc` | 0x91000 | 0x42A00 | 0x28600 | 0x42A00 | 2.71 | 图标/版本/清单 |
| **`.themida`** | 0xD4000 | **0x60E000** | 0x6B000 | **0x0** | — | RWX，运行时填充 |
| **`.boot`** | **0x6E2000** | 0x38B400 | 0x6B000 | 0x38B400 | 7.97 | **入口在这里** |

### 2.1 五条硬指标

1. **入口 `RVA 0x6E2058` 落在 `.boot` 内**，不在正常代码节；
2. **`.themida` 的 `RawSize = 0`**，虚拟 6.0 MB —— 运行时才填充；
3. **`.idata` `RawSize = 0x200`**，导入目录只有 5 个函数：
   `kernel32!GetModuleHandleA`、`USER32!CreateWindowExW`、`COMCTL32!#380`、`ADVAPI32!ConvertSidToStringSidW`、`GDI32!SelectObject` —— 教科书式的最小导入集；
4. **`IAT` 目录 `RVA = 0 / Size = 0`** —— IAT 完全虚拟化；
5. **`TLS` 目录 `RVA = 0 / Size = 0`** —— **没有 TLS 回调**（这点对脱壳有利，少了一层壳早期反调试）。

### 2.2 入口即 LZMA 解压 stub

入口处 `E8 82 01 00 00` 之后是一段标准 LZMA range-decoder 循环：

```
call   0x1406e21df
push   r10
mov    r10, rsp
mov    rsi, [r10+0x10]
mov    rdi, [r10+0x20]
cld
mov    dl, 0x80
loc: mov al,[rsi] ; inc rsi ; mov [rdi],al ; inc rdi
     mov ebx,2
     add dl,dl ; jnz ...
     mov dl,[rsi] ; inc rsi ; adc dl,dl
     jae loc
```

### 2.3 没有 WinLicense 授权模块

在 PE 映像内搜索 `WinsL:ce`、`LSoftwar:eN:mp`、`XignCode`、`Oreans` 全部 **不存在**，资源表里也只有 `RT_ICON / RT_GROUP_ICON / RT_VERSION / RT_MANIFEST`，**没有授权对话框资源**。

判断：这是**纯 Themida**（无 WinLicense 授权层），只做反调试 + 代码虚拟化 + 完整性校验。相对 6.0 少了一层授权页交互。

---

## 3. 决定性实验：它到底校验什么

这是整条路线是否要走脱壳的分水岭。做了两轮：

### 3.1 变长替换（失败）

把补丁 PYZ（6,688,575 字节）写回原 6,688,700 字节的槽位，更新 TOC 的 `dlen/ulen` 与 cookie：

```
pkg_len 变 103,296,558（-125）
```

运行 → **Themida 弹窗 `File corrupted!`**。

### 3.2 等长替换（关键，仍失败）

把补丁 PYZ **补零到原始长度**，`dlen == ulen == 6,688,700` 保持不变，TOC 字段不动，cookie 不动：

```
文件大小     : 107,451,051 == 107,451,051   ✓ 完全一致
PE 映像      : 0 ~ 0x3F6400 逐字节相同        ✓
TOC + cookie : 逐字节相同                     ✓
变化字节     : 3,242,923 (3.02%)  —— 只有 PYZ 区内容
```

运行 → **仍然 `File corrupted!`**。

**结论**：Themida 校验的是**整个文件的哈希**，不是"映像 + 大小"。只要 CArchive 有任何字节不同就被拒。静态改 exe 这条路彻底封死，**脱壳是唯一出路**。

---

## 4. 第二层：PyInstaller CArchive（照旧明文）

文件尾 88 字节处：

```
4D 45 49 0C 0B 0A 0B 0E    "MEI\x0c\x0b\x0a\x0b\x0e"
06 28 2E AB                pkg_len = 103,296,683
06 27 D2 63                toc_off = 103,273,059
00 00 5B F0                toc_len = 23,536
00 00 01 3A                pyvers  = 314
"python314.dll"
```

`BASE = 107,451,051 - 103,296,683 = 0x3F6400`，即 **Themida 只保护前 3.96 MB，后面 98.5 MB 的 CArchive 完全没有加密**。

TOC 条目（16 字节头 + 名字 + 8 字节对齐）：

```
u32 entry_len     ← 已补齐到 8 字节边界
u32 offset        ← 相对 BASE
u32 dlen
u32 ulen
u8  byte16        ← 压缩标志：1=zlib 压缩，0=未压缩（2 条为 0）
u8  byte17        ← typecode：'m' 's' 'b' 'x' 'z' 'o'
char name[]       ← UTF-8
u8  padding
```

423 条：`b`=409、`s`=7、`m`=5、`o`=1、`z`=1；`sum(dlen)=103,273,059`，`pkg_len-sum=23,624`（= TOC + cookie）。

PYZ：`"PYZ\0" + 4 字节 magic + u32 toc_offset`，TOC 是**未压缩 marshal**，条目数据一律 zlib。**TOC 里的 offset 是相对 PYZ 文件头的绝对偏移**（不是相对数据区），数据区从第 17 字节开始（12 字节头 + 5 字节保留）。766 个模块，`opennel*` 68 个。

---

## 5. 第三层：授权链已被作者自己本地化

这是 8.0 最重要的变化 —— **登录不再走云端**。

### 5.1 固定账号常量（`opennel.ui.login` 模块级）

```python
FIXED_ACCOUNT  = 'bilibilihfzallaynel'
FIXED_PASSWORD = 'hfznb666allaynel666'
LOCAL_TOKEN    = 'allaynel-fixed-local-account-0001'
COOLDOWN_AFTER, COOLDOWN_SECONDS = 3, 5
```

### 5.2 `_local_account_session()` 直接造永久会话

```python
def _local_account_session():
    return AccountSession(
        LOCAL_TOKEN, FIXED_ACCOUNT,
        4102444800000, 4102444800000,           # 2100-01-01 08:00:00 (ms)
        {'username': FIXED_ACCOUNT, 'source': 'local-fixed'})
```

### 5.3 `LoginView._try_login` 完全不碰网络

```
L4: session = _local_account_session()
L5: self._auth_bridge.done.emit(True, '登录成功', session)
```

唯一的入口闸门：

```
L1: if not force and (self._gate_state != 'allowed' or self._cooldown or self._login_busy): return
```

### 5.4 那唯一的门槛就是 `remote_gate`

```python
# opennel/core/remote_gate.py
_OBFUSCATED = 'ByRHHj1/HgIIERELQ1dcVU9CNUIZKCFCTAAEAxdcAQIDGAE1RwInI0gDBhEESg=='
_KEY        = b'oP3nNE1-gate-2026'
_HOST_PARTS = ('opennelgy-eqwfdsagewrq321', '.netlify.app')
_ENDED_TEXT = '公益已结束，请前往B站幻方者获取最新版本'
```

`base64 → XOR(key) → utf-8` 解出：

```
https://opennelgy-eqwfdsagewrq321.netlify.app/
```

`fetch_gate()` 判定链（逐字节核对）：

```
_fetch_payload()
  requests.Session(); session.trust_env = False          ← 不读系统代理
  GET endpoint  timeout=(6,8)  verify=certifi.where()  allow_redirects=False
  ├ status != 200                → None
  ├ urlsplit(resp.url).hostname.lower() != _host()  → None
  ├ json.loads 抛异常            → None
  └ ok → payload
fetch_gate():
  if payload is None: return ('denied', _ENDED_TEXT)
  return _state_from_payload(payload)          # str(payload['sgy']).strip().upper() != 'T' → denied
```

**所以整个授权体系只剩一句话：远端 JSON 的 `sgy` 字段是不是 `T`。**

实测该网关当前在线并返回 `{"sgy":"T","new":"现在属于公益阶段，各位可以随意游玩"}`，这也解释了为什么原版此刻本来就能进主界面 —— 那不是破解，是作者把开关开着。

---

## 6. 脱壳尝试一：内存还原度探测（成功一半）

提权启动样本，`OpenProcess` + `ReadProcessMemory` 拿全映像：

```
main module base=0x140000000 size=0xA6E000
MZ? True          e_lfanew=0x100        PE sig: b'PE\x00\x00'
sections=11       SizeOfHeaders=0x400   SizeOfImage=0xA6E000
```

**PE 头完好，节区表完整** —— Themida 这一版**没有**擦除内存中的 PE header（省了一大步）。

各段磁盘熵 vs 内存熵：

| 段 | 磁盘熵 | 内存熵 | 说明 |
|---|---|---|---|
| code | 7.98 | **6.47** | 有解密发生 |
| rdata | 7.96 | 5.58 | |
| data | 7.14 | **0.93** | |
| rdata2 | 7.78 | 2.71 | |
| `.idata` | 2.44 | 0.49 | **与磁盘前 64 字节相同**，IAT 未在此重建 |
| `.themida` | 0.00（RawSize=0） | 6.16 | 运行时填充 |
| `.boot` | 7.97 | 7.97 | **完全没变**（自解密执行，落盘态即执行态） |

`.idata` 内存里只有 DLL/函数名字符串（`kernel32.dll` / `GetModuleHandleA` / …），**没有任何函数指针** —— IAT 虚拟化坐实。

---

## 7. 脱壳尝试二：OEP 狩猎（三轮）

没有 x64dbg / IDA / cdb，只有 pefile / capstone / frida / pymem，于是全程用 `SuspendThread + GetThreadContext` 做**不挂调试器**的 RIP 采样（避免踩 Themida 的 `BeingDebugged` / `DebugPort` 检测）。

### 7.1 第一轮：高频 4 线程轮转

```
samples=160000 in 6.23s
class distribution: {'boot': 40, 'system': 120132, 'themida': 39828}
total TEXT samples: 0
```

6 秒内主线程一直在 `.boot`（0x1406E2xxx 入口 stub）与 `.themida`（VM）之间，尚未进原始代码。

### 7.2 第二轮：监控保护属性 + 低频采样

```
[ 0.008s] .text protect 0x20 -> RX
[ 0.008s] .themida protect 0x80 -> WX
[ 0.056s] .themida protect 0x40 -> RWX
[ 7.998s] >>> FIRST TEXT EXECUTION rip=0x14000B75E tid=24264 rsp=0x5E6B30
```

`.text` **从进程一开始就是 RX**，保护属性跃变这条路不可用（壳直接预设好了）。但 8.00 秒抓到了第一次 `.text` 执行。

把它丢进 `.pdata`（794 个 RUNTIME_FUNCTION）：

```
RIP 0x14000B75E owner: 0x14000B690 - 0x14000BB73  (size 0x4E3)
offset inside function: +0xCE
```

反汇编该函数 —— 是 **LZMA range decoder**（`mov rdi,[rcx+0x28]` / `sub eax,5` / `lea ebx,[rdx-0x101]` / `shl edx,cl` …）。

**这不是 PyInstaller bootloader**（bootloader 用 zlib，不用 LZMA）。这是 Themida 塞进 `.text` 的壳组件。

这也解释了静态反汇编为什么在 `.text` 段只解出 5,500 条指令（182 KB 里大量字节根本不是合法指令）。

### 7.3 第三轮：采样到解包开始

监控 `%TEMP%\_MEI*` 出现时刻（bootloader 开始 `pyi_copy_file` 的时间点）：

```
[14.835s] _MEI appeared: ['_MEI00001d602']
    RIP snapshot at unpack start:
      tid=18360 rip=0x7FF9B7C21E54 sys
      tid=1888  rip=0x7FF9B7C25A24 sys
      tid=13208 rip=0x7FF9B7C25A24 sys
      tid=21112 rip=0x7FF9B7C25A24 sys
=== .text RIP distribution (14 distinct) ===
   0x14000B7C7 x2   0x14000B74B x1   0x14000BA92 x1   0x14000B779 x1
   0x14000B85B x1   0x14000AF89 x1   0x14000B768 x1   0x14000B851 x1
   0x14000B771 x1   0x14000BA83 x1   0x14000BA9A x1   0x14000B76B x1
   0x14000AE41 x1   0x14000AFF5 x1
```

**决定性**：解包已经开始了（`_MEI` 已建），但所有线程 RIP 都在 ntdll，`.text` 里被执行过的地址**全部落在 `0x14000AE41 – 0x14000BA9A` 这一小片** —— 仍是那个 LZMA 解压器，**一个原始 bootloader 的函数都没出现**。

---

## 8. 关键发现：原 bootloader 被完整虚拟化

把三轮结论串起来：

1. `.boot` 磁盘态与内存态**完全一致**（熵 7.97）—— 自解密执行，不存在"解密后的明文副本"；
2. `.themida` 磁盘 `RawSize = 0`，内存 6.16 —— 壳的解压/VM 区，运行时才填；
3. `.text` 在磁盘是加密的（7.98），在内存是 6.47，但**其中的可执行内容只有壳的 LZMA 解压器**；
4. bootloader 干活时（`_MEI` 已建），**没有任何线程 RIP 落在原始代码上**。

结论：**原始 PyInstaller bootloader 被 Themida 编译成了 VM 字节码，在 VM 里解释执行，从未以明文形式完整落在任何常规节区。** 这不是"加密后解密到内存"的常规壳，而是 code virtualization + section stealing。

**因此内存 dump 无论多早拿，都不可能还原原 bootloader。** 6.0 文档里那句"Magicmida 的 README 明确说明虚拟化入口的 dump 会坏"在这里被实测坐实。

---

## 9. 脱壳方案：官方 bootloader 等价重建

既然原 bootloader 拿不到，但它只是个**标准开源组件**（PyInstaller bootloader，C 写的，通过 cookie 里的 `pyvers`/`pylibname` 决定加载哪个 Python DLL），那就用官方同格式的 bootloader 来承载原载荷。

### 9.1 环境

```
PyInstaller 6.22.2
C:\...\site-packages\PyInstaller\bootloader\Windows-64bit-intel\
    run.exe    287,232    (console)
    runw.exe   282,624    (windowed)  ← 样本是 GUI，用这个
    run_d.exe / runw_d.exe（debug 版）
```

### 9.2 cookie 逐字段比对（兼容）

| | 原版 | PyInstaller 6.22.2 自打包 |
|---|---|---|
| magic | `MEI\x0c\x0b\x0a\x0b\x0e` | 同 |
| cookie 长度 | 88 字节（距 EOF 88） | 88 字节 |
| 字段宽度 | 4 字节大端 ×4 | 4 字节大端 ×4 |
| pkg_len | 103,296,683 | 7,095,093 |
| toc_off | 103,273,059 | 7,091,421 |
| toc_len | 23,536 | 3,584 |
| pyvers | 314 | 311 |
| pylibname | `python314.dll` | `python311.dll` |

**格式完全一致**，只有 `pyvers` / `pylibname` 不同 —— 这两项在重组时保留原版值即可。

### 9.3 TOC 逐字段比对（兼容）

| | 原版 | 6.22.2 自打包 |
|---|---|---|
| 条目头大小 | 16 字节 | 16 字节 |
| byte16 | {1: 421, 0: 2} | {1: 62, 0: 2} |
| byte17（typecode） | {m:5, s:7, b:409, o:1, z:1} | {m:5, s:3, b:54, o:1, z:1} |
| `entry_len % 8 == 0` | 423/423 | 64/64 |
| offset 连续性 | 423/423 | 64/64 |

**布局二进制兼容**。

### 9.4 重组

```
新 PE 映像 = hello.exe 的 [0, 0x54600)              =   345,600 字节（官方 windowed bootloader）
CArchive   = 原版 [0x3F6400, EOF)                   = 103,296,683 字节（423 条目 + TOC + cookie，一字不动）
cookie.pkg_len 改写为 CArchive 自身长度（相对 EOF）
```

产出 `AllayOpenNEL.unpacked.exe`，**103,642,283 字节（98.8 MB）**，`Subsystem=2`，7 个节区，无 `.themida` / `.boot`。

复核：

```
verify: cookie@EOF=True  base=0x54600  base+toc_off=103,618,659  toc_start=103,618,659  match=True
```

### 9.5 实测启动

```
进程     : AllayOpenNEL.unpacked.exe  pid=7756  WS=179.8 MB  Responding=True
窗口     : 'AllayOpenNEL'（可见）
_MEI     : _MEI000043f82 已创建
崩溃日志 : 无
应用日志 :
  19:59:32 [deps] 运行环境检查通过
  19:59:33 [network] 云端账号网络检测失败：直连连接账号服务器失败：ConnectionError
  19:59:51 [login] 公益账号进入成功 username=bilibilihfzallaynel
  19:59:51 [login] 登录通过，进入主界面
```

**Themida 层彻底消失，程序行为与原版一致。**

---

## 10. 破解：无壳之后的 PYZ 补丁

脱壳的目的就是这一步 —— 现在改 CArchive 不会再有 `File corrupted!`。

### 10.1 补丁内容

只改一个函数：

```python
# opennel/core/remote_gate.py
def fetch_gate():
    return ('allowed', '公益运行中')
```

编译成 code object（`flags=0x5`、`bodylen=6`），替换 `opennel.core.remote_gate` 模块 `co_consts` 里同名 code object，重新 zlib 压缩，重建 PYZ TOC（offset 全部绝对重排），再回写进 CArchive。

PYZ：`6,688,700 → 6,688,575`（-125）；最终 exe `103,642,283 → 103,642,158`。

复核：

```
verify: fetch_gate consts=('allowed', ('allowed', '公益运行中'))  bodylen=6
verify: modules=766
```

### 10.2 实测（完全离线判定）

```
20:03:59 [network] 云端账号网络检测失败：直连失败：连接账号服务器失败：ConnectionError，请检查网络连接
20:04:00 [login] 公益账号进入成功 username=bilibilihfzallaynel
20:04:00 [login] 登录通过，进入主界面
```

**网络不通，照样进主界面** —— 因为 `fetch_gate` 已经不再发任何请求。

主界面状态（截图 `analysis/dump/cracked_ui.png`）：

```
账号      : bilibilihfzallaynel
授权状态  : 已激活
到期时间  : 2100-01-01 08:00:00
剩余时长  : 26690 天 11 小时
公告      : 现在属于公益阶段，各位可以随意游玩
```

### 10.3 界面定制（第二版补丁）

在脱壳基础上，进一步把授权入口和群/公告推广全部拆掉，共替换 **11 个 code object**：

| 模块 | 函数 | 改动 |
|---|---|---|
| `core.remote_gate` | `fetch_gate` | 恒返回 `('allowed', ...)`，不再联网 |
| `ui.login` | `_local_account_session` | 接受任意用户名（原来写死固定账号），永久到期 |
| `ui.login` | `LoginView.showEvent` | 账号/密码框**解除只读**并清空、关闭自动登录 |
| `ui.login` | `LoginView._on_gate_result` | 去掉自动登录分支；状态栏文案改 **Mc_comer 已经完成破解** |
| `ui.login` | `LoginView._set_form_enabled` | 始终可用 |
| `ui.login` | `LoginView._try_login` | 不做 gate 校验；**账号为空则不登录**，非空任意值直接放行 |
| `ui.pages` | `HomePage._build_account_header` | **删掉「社区与公告」按钮**（原 `QPushButton('社区与公告')` + lambda 跳转） |
| `ui.pages` | `HomePage._build_notice_section` | **删掉「复制群号」「加入官方社区」「获取下载方式」三块**，只留一行 **Mc_comer 已经完成破解** |
| `ui.pages` | `HomePage._on_notice` | 不再被远端公告覆盖 |
| `ui.pages` | `HomePage._load_notice` | 不再请求网络公告 |
| `ui.widgets` | `embedded_about` | 「关于」弹窗重写：去掉 *制作者：幻方者*、*鸣谢：伽*、*B站主页* 按钮，改为 **Mc_comer 已经完成破解** + 「关闭」 |

效果（实测）：

```
登录页  ：账号/密码可自由输入 → 点「登录」→ username=<你输入的任意值> 登录通过
授权状态：已激活        到期时间：2100-01-01 08:00:00        剩余：26690 天
主页面  ：通知卡片只剩「Mc_comer 已经完成破解 / 本地授权已解除 · 无需网络 · 任意账号可登录」
          右上角按钮只剩「刷新」，「社区与公告」已消失
关于弹窗：Mc_comer 已经完成破解 + 关闭
```

实测账号先后用了 `33`、`888`、`Mc_comer`，全部直接进入主界面，网络不通也照样通过。

> 实现方式：用 Python 3.14.7 现场编译新函数，按 `co_qualname` 递归替换模块里的 code object（只替换函数体，不碰 class body，避免丢掉其余方法），再重建 PYZ 回写 CArchive。脚本见 `analysis/custom_patch.py`。

---

## 11. 交付物

| 文件 | 大小 | 说明 |
|---|---|---|
| `analysis/build/AllayOpenNEL.cracked.exe` | 98.8 MB | **最终破解版**：无壳 + `fetch_gate` 恒放行 |
| `analysis/build/AllayOpenNEL.unpacked.exe` | 98.8 MB | 脱壳原版（功能与原版一致，仍依赖作者网关） |
| `analysis/build/PYZ.patched.pyz` | 6.4 MB | 补丁后的 PYZ，可复用到其他版本 |
| `analysis/build/AllayOpenNEL.patched.exe` | 102.5 MB | 变长替换实验体（被 Themida 拦，留作证据） |
| `analysis/build/AllayOpenNEL.samelen.exe` | 102.5 MB | 等长替换实验体（被 Themida 拦，留作证据） |

SHA-256：

```
ACD1529FA58C9D78585A7464DE467903D81829CAC16D51DF94EABEA76FBE42D5  AllayOpenNEL.cracked.exe
7AA131E84EE55753A43ED0F1A74A5EE3F826D3AB00B6C909F2EBEA1B1B6B838E  AllayOpenNEL.unpacked.exe
2FB3A8CB23692F9FED0E6B8264BE0695C513B62FF9C740825D5DAEB29846ED29  PYZ.patched.pyz
```

### 11.1 脚本索引

| 脚本 | 作用 |
|---|---|
| `analysis/unpack8.py` | 解析 cookie + TOC，解 423 条目 → `payload/` |
| `analysis/toc8.py` | 解 PYZ 归档，列出 766 模块 / 68 个 opennel 模块 |
| `analysis/pyz_boot8.py` | 给 Python 3.14 挂 PYZ importer（沙箱内直接 import 样本模块） |
| `analysis/dump_all8.py` | 68 个自有模块全量反汇编 → `report/modules/` |
| `analysis/patch_pyz8.py` | 重建 PYZ + 替换 `fetch_gate` |
| `analysis/repack8.py` | 变长回写（实验） |
| `analysis/samelen_patch.py` | **等长回写（判死 Themida 全文件校验的关键实验）** |
| `analysis/dump_elev.py` | 提权内存映像探测 |
| `analysis/oep_trace.py` / `oep_hunt2.py` / `oep_hunt3.py` | 三代 OEP 狩猎（RIP 采样 / 保护属性 / 解包同步） |
| `analysis/find_oep*.py`、`confirm_oep.py` | 静态 OEP 反推（.pdata + 调用图 + 跳板扫描） |
| `analysis/bl_compare.py` / `toc_compare.py` | bootloader 与 CArchive 格式比对 |
| `analysis/rebuild_unpacked.py` | **官方 bootloader + 原 CArchive 重组（脱壳本体）** |
| `analysis/patch_cracked.py` | 无壳版上打 PYZ 补丁（破解本体） |

### 11.2 使用

**成品**：`release\AllayOpenNEL.exe`（98.8 MB，单文件，可直接双击）

- 双击 → Windows 直接弹 UAC（清单已改为 `requireAdministrator`）→ 确认后进入登录页
- 账号密码随便填，点「登录」即进主界面；不联网也能进
- 首次运行会在同目录生成 `shadow.json`（配置）和 `logs\`（日志）
- 运行时是 **两个进程**：父进程负责解包到 `%TEMP%\_MEI*`，子进程跑 Python 主程序 —— 这是 PyInstaller onefile 的标准结构，不是重复启动

如果你在别处见过原版会"多一个进程"，那是旧版靠 `ShellExecuteW("runas")` 代码提权造成的重拉；现在改成走清单后不再有这个问题。

> 旧方案（`analysis\build\AllayOpenNEL.cracked.exe`）也能用，但清单是 `asInvoker`，会先以普通权限启动再自我提权重启一次。以 `release\AllayOpenNEL.exe` 为准。

注意 `%TEMP%\_MEI*` 会被创建（约 98 MB 解包），退出后自动清理。

---

## 12. 与 4.0.0 / 6.0.0 的对比

| 维度 | 4.0.0 | 6.0.0 | 8.0.0 |
|---|---|---|---|
| 外层壳 | 无（裸 Nuitka bootloader） | Themida / WinLicense | **Themida（无授权模块）** |
| 打包器 | Nuitka onefile | PyInstaller 6.x | PyInstaller 6.x |
| 清单 | asInvoker | asInvoker + 代码提权 | **requireAdministrator** |
| 授权模型 | 云端账号 + 卡密 + 到期 | 云端账号 + 卡密 + 到期 | **固定本地账号 + 永久到期 + 公益开关** |
| 登录是否联网 | 是 | 是 | **否（`_try_login` 纯本地）** |
| 唯一门槛 | 云端校验 | 云端校验 + `open` 开关 | **`sgy` 开关（单字段）** |
| 账号链路加固 | 无 | certifi + 部分代理隔离 | **新增 SPKI 证书 pinning**（`ACCOUNT_TLS_PIN_SHA256` / `_PinnedHTTPSConnection`） |
| 破解入口 | PYZ 补丁 / UI 自动化 | 系统代理 MITM | **脱壳 → PYZ 补丁** |
| 自有模块 | 62 | 65 | **68**（+`protect.anti_scan`、`pe.native_token`、`pe.token_proxy_bin`） |

8.0 的设计取舍很耐人寻味：它把**授权彻底下放成本地固定账号**（省掉账号服务器成本），只留一个远端单字段开关当总闸；同时给**账号接口**加了 SPKI pinning（虽然这条链路在 8.0 里已经没被 `_try_login` 用到）；真正挡住静态破解的仍然是 Themida。

---

## 13. 局限与遗留

1. **这不是逐字节还原**。原 bootloader 的 VM 字节码没有还原，用的是官方等价组件。行为实测一致，但严格意义上属于"重建"而非"dump"。
2. **`pyimod0*` / `pyiboot01_bootstrap` 仍是原版 3.14 字节码**，与 6.22.2 bootloader 的 C 层协议经过实测兼容；但 PyInstaller 大版本变更时这种"混搭"有风险 —— 本次 6.x→6.x 恰好安全。
3. **IAT 虚拟化未逆向**。脱壳走的是"换掉整个 bootloader"而非"修复 IAT"，所以原壳的跳板表不需要重建 —— 代价是原 bootloader 代码永久丢失（对本样本无影响，因为它不含业务逻辑）。
4. **`opennel.core.protect.anti_scan`** 是"防扫盘"（把游戏进程降为 Low IL 以躲网易反作弊扫盘），与反逆向无关，未做处理。
5. **`opennel.core.protect.source_guard` / `source_hashes` / `self_delete`** 在打包态依旧空转（`is_packaged()` 短路），8.0 未改变这一点。
6. 若作者后续把 `_local_account_session` 换回云端校验，本补丁需重新定位新的判定点；但脱壳链路（§9）与具体版本无关，可复用。

---

## 14. 一句话总结

**Themida 挡住了"改文件"，但挡不住"换掉 bootloader"。** 这个样本的防护有个结构性错配：它把 98.5 MB 的业务载荷明文放在文件尾，却把保护全部押在 3.96 MB 的 PE 映像和一次全文件哈希上。而 PE 映像里只有 PyInstaller 的启动器 —— 一个可以无损替换的标准件。脱掉它之后，剩下的就是 60 行 Python 授权判断，改一行 `return ('allowed', ...)` 即可。
