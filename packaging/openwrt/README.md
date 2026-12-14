# OpenWrt 部署

发行包包含静态链接的 Linux musl 程序，适用于 x86-64、AArch64 和 ARMv7 hard-float（需要相应 CPU 与内核支持）。MIPS 暂不提供发行包。请选择与设备实际架构相符的压缩包，确认设备有足够的持久存储与内存。

在解压后的目录中，以管理员身份执行：

```sh
install -m 0755 originpilot /usr/sbin/originpilot
install -m 0755 openwrt/originpilot.init /etc/init.d/originpilot
[ -e /etc/config/originpilot ] || cp openwrt/originpilot.config /etc/config/originpilot
uci set originpilot.main.enabled=1
uci commit originpilot
/etc/init.d/originpilot enable
/etc/init.d/originpilot start
```

默认仅监听 127.0.0.1:8080，可通过 SSH 本地端口转发访问管理界面。若需局域网访问，请将 listen 配置为路由器的 LAN 地址并配置防火墙，避免向 WAN 直接开放管理端口。首次启动后，按页面提示使用数据目录中的 setup-token 完成初始化。默认使用 SQLite，数据和密钥保存在 /etc/originpilot；备份时应保留整个目录。修改 UCI 配置后执行 /etc/init.d/originpilot restart。

默认启用 DDNS、手动地址获取、云端查询、资源发现和历史报告，关闭其他运行模式、多用户和邮件通知。可编辑 disable_features，以英文逗号分隔需禁用的功能。网卡模式使用运行程序所在网络命名空间的网卡名称（如 pppoe-wan），不使用 UCI 逻辑接口名称。IPv4、IPv6 分别配置 A、AAAA 记录。

升级时先停止服务、备份数据目录、替换二进制文件，再启动服务；保留已有 UCI 配置。低存储设备可将数据目录配置到持久挂载的外部存储。
