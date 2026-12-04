# -*- coding: utf-8 -*-
"""host_stub.py —— 仅用于让 PyInstaller 打出一个「干净的 windowed 宿主」。

它本身不做任何事。allay8.py rebuild 只取这个 exe 的 PE 映像部分
（bootloader），真正的载荷来自原版样本的 CArchive。

生成命令（allay8.py host 会自动执行）：

    python -m PyInstaller --noconfirm --onefile --windowed --uac-admin \
        --name allay_host --distpath dist --workpath work --specpath . host_stub.py
"""

import sys

if __name__ == "__main__":
    sys.exit(0)
