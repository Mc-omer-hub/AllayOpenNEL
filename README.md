# AllayUnpack-8.0.0

**AllayOpenNEL 8.0.0 脱壳与本地化补丁工具**

针对 `AllayOpenNEL.exe`（107,451,051 字节，SHA-256 `8CFD3656…22B38F`）。
外层 Themida，内层 PyInstaller 6.x onefile，业务逻辑是 Python 3.14 字节码。

工具做四件事：**解包** → **生成宿主** → **脱壳重组** → **打补丁**，产物是 98.8 MB 的单文件 exe，不依赖任何网络服务。

---

## 一、这个样本的结构

```
AllayOpenNEL.exe
├── 0x000000 ~ 0x3F6400   PE 映像（3.96 MB）
│   ├── .text/.rdata/...  加密态，熵 7.9+
│   ├── .idata (RawSize 0x200)  仅 5 个导入函数
│   ├── .themida (RawSize 0, VSize 6.0 MB)  壳的 RWX 解压区
│   └── .boot   (VSize 3.7 MB)  入口 RVA 0x6E2058，自解密执行
└── 0x3F6400 ~ EOF        PyInstaller 6.x CArchive（98.5 MB，**完全明文**）
    ├── 423 个条目（body 409 / script 7 / module 5 / option 1 / PYZ 1）
    └── PYZ.pyz  766 个模块，其中 opennel* 68 个
```

Themida 的三条硬指标：入口落在 `.boot`、`.themida` 的 `RawSize = 0`、`IAT` 目录 `RVA = 0`。没有 TLS 回调，也没有 WinLicense 授权模块（搜不到 `WinsL:ce` / `LSoftwar:eN:mp`，资源里没有授权对话框）——是纯 Themida。

CArchive 的 cookie 是 88 字节（`MEI` magic + 4 个 u32 大端 + 64 字节 DLL 名），TOC 条目 16 字节头 + 8 字节对齐，第 16 字节是压缩标志、第 17 字节是 typecode。

---

## 二、为什么必须脱壳

先做两轮实验，结论很干脆：

| 实验 | 文件大小 | PE 映像 | TOC/cookie | 改动范围 | 结果 |
|---|---|---|---|---|---|
| 变长替换 PYZ | 变 | 不变 | 变 | PYZ 区 | `File corrupted!` |
| **等长替换 PYZ**（补零到原始长度） | **不变** | **逐字节相同** | **逐字节相同** | 仅 PYZ 内容 3.02% | **仍 `File corrupted!`** |

**Themida 校验的是整个文件的哈希**，不是"映像 + 文件大小"。所以任何字节不同都会被拒——改 CArchive 这条路彻底封死。

那脱壳呢？先看内存里能不能直接 dump 出原始代码：

| 区段 | 磁盘熵 | 内存熵 | 说明 |
|---|---|---|---|
| `.text` | 7.98 | 6.47 | 有解密 |
| `.data` | 7.14 | 0.93 | 有解密 |
| `.themida` | 0.00 (RawSize=0) | 6.16 | 运行时填充 |
| `.boot` | 7.97 | **7.97** | 磁盘态等于内存态，自解密执行 |

内存里 PE 头完好、节区表完整，看着可以 dump。但用 `SuspendThread` + `GetThreadContext` 做 RIP 采样后发现：

- 6.23 秒内 16 万次采样：`{'boot': 40, 'system': 120132, 'themida': 39828}`，`.text` 命中 **0**
- 8.00 秒首个 `.text` RIP = `0x14000B75E`，落进 `.pdata` 的 `0x14000B690-0x14000BB73`——反汇编出来是 **LZMA range decoder**，不是 bootloader
- 14.8 秒 `%TEMP%\_MEI*` 已创建（bootloader 正在解包），但 `.text` 里被执行过的 14 个地址**全部**落在 `0x14000AE41-0x14000BA9A` 那一片，仍是壳的 LZMA

也就是说：**原始 PyInstaller bootloader 被完整虚拟化进了 VM，从未以明文形式出现在任何常规节区**。这也是静态反汇编在 182 KB 的 `.text` 里只解出 5500 条指令的原因——大量字节根本不是合法指令。

**结论：内存 dump 无法还原原程序。**

---

## 三、脱壳思路：换掉 bootloader

既然原 bootloader 拿不到，但它只是个标准开源组件——负责读 cookie、解包、加载指定 Python DLL、执行 `pyiboot01_bootstrap`。那就用**官方同格式的 bootloader** 来承载原载荷。

比对确认二进制兼容：

| 项目 | 原版 | PyInstaller 6.x 自打包 |
|---|---|---|
| cookie 长度 | 88（距 EOF 88） | 88 |
| 字段宽度 | 4 字节大端 ×4 | 同 |
| TOC 头 | 16 字节 | 16 |
| byte16 | {1: 421, 0: 2} | {1: 62, 0: 2} |
| byte17 | {m:5, s:7, b:409, o:1, z:1} | {m:5, s:3, b:54, o:1, z:1} |
| `entry_len % 8` | 423/423 | 64/64 |
| offset 连续性 | 423/423 | 64/64 |

唯一差异是 `pyvers` 和 `pylibname`（`314`/`python314.dll` vs `311`/`python311.dll`）——**重组时保留原版值**即可，bootloader 本来就是按 cookie 决定加载哪个 Python。

重组公式：

```
new_exe = host_exe[:host_carchive_base]  +  original_exe[original_carchive_base:]
                 ↑ 345,600 字节官方 windowed bootloader      ↑ 103,296,683 字节原载荷，一字不动
cookie.pkg_len 改写为 CArchive 自身长度（相对文件尾）
```

产物 103,642,283 字节，7 个标准节区，无 `.themida` / `.boot`，入口 `0xE310`。启动即进登录页，崩溃日志为空。

---

## 四、补丁内容

8.0.0 的授权链其实已经被作者下放到本地了——`LoginView._try_login` 直接构造一个永久会话，**不请求云端账号接口**：

```python
FIXED_ACCOUNT  = 'bilibilihfzallaynel'
FIXED_PASSWORD = 'hfznb666allaynel666'
LOCAL_TOKEN    = 'allaynel-fixed-local-account-0001'

def _local_account_session():
    return AccountSession(LOCAL_TOKEN, FIXED_ACCOUNT,
                          4102444800000, 4102444800000,   # 2100-01-01
                          {'username': FIXED_ACCOUNT, 'source': 'local-fixed'})
```

唯一的外部门槛是 `remote_gate.fetch_gate()`：

```python
GET https://opennelgy-eqwfdsagewrq321.netlify.app/   # base64 + XOR(key) 混淆
→ {"sgy": "T"}  →  ('allowed', '公益运行中')          # 不是 T 就 denied
```

所以补丁只有一句话：

```python
def fetch_gate():
    return ('allowed', '公益运行中')
```

在此基础上再做界面定制，共替换 **11 个 code object**：

| 模块 | 函数 | 改动 |
|---|---|---|
| `core.remote_gate` | `fetch_gate` | 恒返回 allowed，不联网 |
| `ui.login` | `_local_account_session` | 接受任意用户名，永久到期 |
| `ui.login` | `LoginView.showEvent` | 解除输入框只读、清空、关闭自动登录 |
| `ui.login` | `LoginView._on_gate_result` | 去掉自动登录分支，状态栏文案替换 |
| `ui.login` | `LoginView._set_form_enabled` | 始终可用 |
| `ui.login` | `LoginView._try_login` | 不做 gate 校验；账号非空即放行 |
| `ui.pages` | `HomePage._build_account_header` | 删掉「社区与公告」按钮 |
| `ui.pages` | `HomePage._build_notice_section` | 删掉「复制群号 / 加入官方社区 / 获取下载方式」 |
| `ui.pages` | `HomePage._on_notice` | 不被远端公告覆盖 |
| `ui.pages` | `HomePage._load_notice` | 不请求网络公告 |
| `ui.widgets` | `embedded_about` | 「关于」弹窗重写，去掉作者/鸣谢/B站主页 |

效果：

```
登录页  ：账号密码随便填 → 点「登录」→ 进主界面
授权状态：已激活    到期时间：2100-01-01 08:00:00    剩余：26690 天
主页面  ：Mc_comer 已经完成破解 ／ 本地授权已解除 · 无需网络 · 任意账号可登录
```

---

## 五、用法

### 环境

- **CPython 3.14**（必须——样本字节码是 3.14，`marshal` 跨版本读不了）
- `pyinstaller >= 6.0`（只在需要生成宿主时用；也可以用现成的 PyInstaller 6.x windowed exe）
- 无其他第三方依赖，工具只用 `sys / os / marshal / zlib / types`

### 一键

```bash
python allay8.py all AllayOpenNEL.exe
# 产物：AllayOpenNEL.cracked.exe
```

会自动走完 解包 → 生成宿主 → 脱壳 → 打补丁 → 回写。

### 分步

```bash
# 1. 解包（423 条目 + PYZ 落地到 payload/）
python allay8.py unpack AllayOpenNEL.exe

# 2. 生成宿主（PyInstaller windowed + requireAdministrator）
python allay8.py host

# 3. 脱壳：宿主映像 + 原 CArchive
python allay8.py rebuild AllayOpenNEL.exe -H allay_host.exe -o unpacked.exe

# 4. 生成补丁 PYZ
python allay8.py patch -i payload/PYZ.pyz -o payload/PYZ.custom.pyz

# 5. 回写
python allay8.py repack unpacked.exe payload/PYZ.custom.pyz -o AllayOpenNEL.cracked.exe

# 可选：反汇编 68 个自有模块
python allay8.py dump -i payload -o report
```

### 已有宿主？

`rebuild` 的 `-H` 接受任何 PyInstaller 6.x 打的 `--windowed` exe。建议带 `--uac-admin`，这样产物的清单是 `requireAdministrator`，双击直接由 Windows 提权，不会出现"先普通权限启动、再自我提权重启"的双进程现象。

---

## 六、项目结构

```
AllayUnpack-8.0.0/
├── allay8.py        # 全部逻辑（解析 / 脱壳 / 补丁 / 回写）
├── host_stub.py     # 生成宿主用的最小入口，本身不做任何事
├── README.md
├── LICENSE
└── requirements.txt
```

---

## 七、已知限制

1. **不是逐字节还原**。原 bootloader 的 VM 字节码没有还原，用的是官方等价组件。行为实测一致，但严格说属于"重建"而非"dump 脱壳"。
2. **`pyimod0*` / `pyiboot01_bootstrap` 仍是原版 3.14 字节码**，与 6.x bootloader 的 C 层协议经实测兼容；跨大版本（如 5.x ↔ 6.x）混搭有风险。
3. **IAT 虚拟化未逆向**。脱壳走的是"换掉整个 bootloader"，所以不需要重建壳的跳板表——代价是原 bootloader 代码永久丢失（对本样本无影响，它不含业务逻辑）。
4. **必须 Python 3.14 才能处理 PYZ**。用低版本会直接报版本检查失败。
5. 作者后续若把 `_try_login` 换回云端校验，补丁需重新定位判定点；但脱壳链路与版本无关，可复用。

---

## 八、附：关键数据

```
样本大小   107,451,051 字节
SHA-256    8CFD365672F4D7899AF2319EF8502FB789679B75CD122221C03998678122B38F
入口       RVA 0x6E2058（.boot）
ImageBase  0x140000000
节区       11 个：.text .rdata .data .pdata .tls .rdata2 .reloc .idata .rsrc .themida .boot
CArchive   base 0x3F6400，423 条目，pyvers 314
脱壳产物   103,642,283 字节，7 节区，入口 0xE310
最终产物   103,635,269 字节（补丁 PYZ 后）
网关       https://opennelgy-eqwfdsagewrq321.netlify.app/
混淆       base64 + XOR(key='oP3nNE1-gate-2026')
```

---

## 九、声明

本项目用于逆向工程方法研究与二进制格式学习。所涉样本、服务与商标归各自权利人所有；工具本身不包含任何原版文件，也不提供下载。

如果你在研究类似结构的 PyInstaller + Themida 样本，`allay8.py` 里的 CArchive/PYZ 解析与重组部分是通用的，改一下 patch 表即可复用。
