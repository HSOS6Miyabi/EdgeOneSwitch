# 普通 DNS 自动切换与 DDNS：升级及异常恢复

[云平台接入](providers.md#11-普通公网-dns) · [运维与事件](operations.md)

## 升级与授权

- 自动切换和动态 DNS 仅管理四家供应商的普通 DNS 记录：Cloudflare DNS、DNSPod、阿里云云解析 DNS、AWS Route 53。先创建并核对正确的 Zone／Hosted Zone／解析主域名；OriginPilot 不创建 Zone、CDN 实例、代理、负载均衡或证书。
- 管理范围是**供应商、Zone、完整 DNS 名称、记录类型**，并且记录必须属于受支持路由：Cloudflare DNS 未开启代理且无特殊路由，DNSPod/阿里云为默认线路，Route 53 为公网 Zone 中的简单单值记录集。A 用 IPv4，AAAA 用 IPv6，同一名称的 A 与 AAAA 分开建站；普通 DNS 自动切换也支持同型 CNAME，DDNS 不支持 CNAME。
- 已有站点保留其记录 ID，无需重建或清空 ID。按名称登记时，Cloudflare DNS、DNSPod、阿里云可以留空 ID；Route 53 用 Hosted Zone、完整名称和类型，不填任意数字 ID。按名称管理的同一范围只能有一位写入者。仅在两边都显式选择不同普通 A/AAAA 记录 ID 并开启按 ID 覆盖时才允许共存；这样的共享范围仍禁止自动创建。
- 上线前备份应用数据库和数据目录中的密钥，先在独立测试站核对“查询云端”。若原记录已存在，普通自动切换登记还要求云端值确实属于配置的候选列表。保存配置和查询云端不会写 DNS。一个受管理范围只运行一套活动控制器，不让其他程序或服务商托管策略同时写它。

用于自动切换或 DDNS 的 Cloudflare DNS 令牌须在目标 Zone 有 **DNS Write**（控制台可能叫 **DNS Edit**）和 **Load Balancers Read**。无论记录已存在还是缺失，程序都要读完精确 DNS 查询和同 Zone 的负载均衡列表，避免普通记录被同名负载均衡覆盖。读取权限不足则停止自动写入；不需要负载均衡写权限。其他供应商仅对目标资源授予所需读取、更新和创建权限。

## 如何写入和确认

| 供应商查询结果 | 控制器行为 |
| --- | --- |
| 找到一个符合身份的普通记录 | 通过自动切换的健康判据重新选中合格候选，或 DDNS 得到新的合法 IP 后，按原记录更新。同一 DDNS IP 不重复写。换值不会重新登记该站点或改变记录的管理身份；Route 53 例外使用同一事务删除旧 RRset 并创建新 RRset。 |
| 精确范围确证缺失 | 可登记等待自动处理。取得新的健康候选或 DDNS 地址后，再查缺失才发一次创建；新记录 TTL 为 600 秒。供应商受理不等于写入完成。Cloudflare DNS、DNSPod、阿里云 DNS 要取得创建响应中的记录 ID，并读回核对完整名称、类型、该 ID 和目标值才绑定。Route 53 无逐条 ID，须先取得有效的 `ChangeInfo.Id` 受理凭证，再核对 Hosted Zone、完整名称、类型和目标值；变更 ID 不是记录 ID。同一个地址不足以认领记录；缺少可用的创建凭证时，超时或重启也不会自动重发、绑定或覆盖。 |
| 401/403、限流、超时、分页不完整，或有同名复杂路由、歧义、不同 ID | 不能把这些当作缺失，不据此创建或接管其他记录。先查权限、分页和实际用途。已发出的请求如果结果不明，先读取供应商状态，不因一次报错立即重发。 |

更新既有记录保留其 TTL、记录类型与身份：Cloudflare PATCH 只提交 `content`，原 TTL 不一致时不应仅凭地址判断更新成功；DNSPod 只修改 `value`，阿里云提交原主机记录、类型、线路与 TTL。Route 53 没有逐条记录 ID；同一 Hosted Zone 的简单单值 RRset 用同一个事务替换旧值，保持名称、类型和 TTL。云 API 的读回确认不能证明权威 DNS 已全部应用或递归缓存已刷新。Route 53 的 [ListResourceRecordSets](https://docs.aws.amazon.com/Route53/latest/APIReference/API_ListResourceRecordSets.html) 可以返回仍在部署中的变更；仍要通过独立公网监视核对业务。

## 创建结果不明或原 ID 已失效

1. **暂停该实例，保留事件和请求标识。** 已发出的操作仍可只读确认。WebUI 的“确认云端切换”或 DDNS 的“等待 DNS 确认”表示尚未确认；查看随后的确认超时或 API 异常。正在确认时，编辑和删除受保护，请等该窗口结束；DNSPod 新记录短时查不到时，[官方建议](https://cloud.tencent.com/document/api/1427/56180)至少等 30 秒再查询，不是重新创建。
2. **在供应商控制台或精确的只读查询中核对同一范围。** 查看 Zone、完整名称、类型、线路/路由、计划值及请求记录，确认哪条是本业务拥有的普通记录，并取得供应商分配的确切 ID。值相同、仅同名或仅时间相近都不足以认领。Route 53 核对确切的简单单值记录集，不猜 ID。
3. **确权后再主动登记。** 待确认状态结束后，在仍暂停的站点里编辑并保存已核实的 ID；普通自动切换还要确认当前值是合法候选。仅原样重存不会解除未知创建保护。Route 53 的身份没有可替换的逐记录 ID；如果保存相同 Zone／名称／类型仍冻结，只有运维在确证归属后，才考虑导出报告、备份并明确批准逐站点重新登记。重新登记只涉及这一条 OriginPilot 管理配置，不删除云端记录；移除本地站点会丢失其应用内事件与检查历史。若不能确定唯一归属、仍返回不同 ID 或查证不完整，维持暂停交人工，不清数据库待确认字段，不批量删除同名记录，不为绕过检查而清空 ID 或开启覆盖。
4. **恢复控制前先验证。** 确认无其他写入者、健康检查或 IP 发现正常，再启用实例，并继续区分云端读回和公网 TTL 生效。

## 验证索引

本文是候选版本的操作说明，不是生产发布凭证。DNS 核心验收快照为 `32a6941766dc7230a030c390615d5b2e079d8b40`；后续的 Load Balancers Read 门槛和未知 ID 冻结分别来自 `928ecec`、`7109678` 及 DDNS 修补：

- `cargo test --offline --bin originpilot`：本地套件 113 项全绿；这次全套运行未启用外接 PostgreSQL。DDNS 19 项包含本机 Cloudflare HTTP、IP 发现和 SQLite：只创建一次、仅按原 ID 覆盖、写入已应用后模拟 504、重启查回不重放。
- 另用独立 PostgreSQL 17.12 实跑 3 项：正式数据库 contract、并发 scope／同一所有者 A+AAAA 及 ID／事件持久化、并行连接下 v6→v7 迁移并保留所有者与历史。集群已关闭，未连接生产 DNS/CDN 或数据库。补充 PG 驱动与测试日志单独留存；未将它们算成生产验证。
- 补充的本机 HTTP 契约验收：EdgeOne 5 项通过，包括直连/同组权重双向切换及入口 IPv6 开关不变的 8 个组合；Route 53 4 项通过，包括保留 TTL 的原子替换、缺失创建、竞态拒绝及分页/特殊记录。夹具和范围见 [EdgeOne](../tests/EDGEONE_OFFICIAL_CONTRACT.md)、[双向矩阵](../tests/EDGEONE_FAMILY_STATE.md)、[Route 53](../tests/ROUTE53_STATE_COVERAGE.md)。这些测试没有使用真实云端凭据，不验证签名互通、账户资源权限、真实请求传播或客户端流量。

官方接口：[Cloudflare DNS](https://developers.cloudflare.com/api/dns/records/)、[负载均衡列表](https://developers.cloudflare.com/api/load-balancers/account/methods/list/)及[令牌权限](https://developers.cloudflare.com/fundamentals/api/reference/permissions/)、[DNSPod CreateRecord](https://cloud.tencent.com/document/api/1427/56180)、[阿里云 AddDomainRecord](https://www.alibabacloud.com/help/en/dns/api-alidns-2015-01-09-adddomainrecord)、[Route 53 ChangeResourceRecordSets](https://docs.aws.amazon.com/Route53/latest/APIReference/API_ChangeResourceRecordSets.html)。
