# 小红书 CLI · 本地安全分支

基于 [jackwener/xiaohongshu-cli v0.6.4](https://github.com/jackwener/xiaohongshu-cli/tree/v0.6.4)，沿用上游 Apache-2.0 许可。此分支使用非官方接口。平台可能要求验证、限制操作或更改接口。未验证真人账号可用性。

## Ubuntu 上运行

只使用仓库内的 `./safe-xhs`。直接调用 Python、虚拟环境中的 xhs 或安装上游 PyPI 版本都不能提供这个启动器的文件系统隔离。需使用 Ubuntu 系统 Python、bubblewrap 和锁定的项目环境。首次准备开发环境可运行 `uv sync --locked --extra dev --python /usr/bin/python3`。不要使用管理员权限。隔离启动失败时停止。

```sh
./safe-xhs --offline-test
./safe-xhs --help
./safe-xhs login
./safe-xhs status
./safe-xhs my-notes
./safe-xhs logout
```

登录前在本人终端设置至少 12 个字符的独立本地口令，再用小红书 App 扫码。勿分享口令、二维码、令牌或会话文件。每次启动按需解锁，七天后需要重新扫码。登录会替换当前会话并清除旧草稿及缓存。退出仅删除本地会话、缓存及草稿，如需撤销远端登录，请在官方客户端管理设备。

## 发布与互动

1. 将要发布的图片放入 `~/.local/state/xhs-safe/media/`，在隔离环境中使用 `/media/文件名`。原图和 EXIF 会原样上传，请先检查。若设置了 XDG_STATE_HOME，使用该目录代替 ~/.local/state。
2. 运行 `./safe-xhs post --private --title "标题" --body "正文" --images /media/example.jpg` 只预览。登录后可以确认保存一份本地加密草稿，覆盖上一次草稿。省略 --private 表示公开。
3. 经本人明确同意后，在原命令的 post 前加 --write，逐项复核并确认。标题、正文、话题、可见范围、图片路径和内容须与草稿一致。确认后草稿即失效。若执行结果不明，先在官方客户端核实，再决定是否重新制稿。
4. 评论、回复、关注、点赞和收藏等操作同样需要 --write 和终端确认。删除还需 --allow-delete 和手输目标。拒绝批量或无人值守写入。不要在命令参数中输入密码或令牌，终端历史和进程列表可能保留参数。

## 安全边界

- 启动器不挂载个人主目录、日常浏览器配置或桌面会话。媒体目录只读。正常模式可联网，HTTP 客户端仅允许指定小红书 HTTPS 主机，拒绝重定向和环境代理。这不是机器级网络防火墙。
- 私有数据位于 `~/.local/state/xhs-safe/private/.xhs-safe/`。会话、搜索缓存、笔记索引和草稿采用 scrypt 与 AES-GCM，使用独立随机盐和随机数。audit.jsonl 仅记录 UTC 时间、命令名和状态，保留在退出后。终端输出另计。
- 确认限制作用于 CLI。直接导入 Python 客户端、恶意依赖、被控制的同用户进程或被攻陷的主机仍可能绕过这些措施。请勿将真实账号用于自动化测试。
- 离线测试不连接平台。上游的在线读取和真实写入测试不在验证范围内。更新时先核对源码和 uv.lock，再做离线回归。回退代码前先退出，避免把新版本数据交给其他实现。
