# 腾讯云 EdgeOne：双向源站地址族及入口状态验收（V3）

这是对 V2 独立模拟的初始状态扩展。既有协议、失败响应和源站更新限制完全沿用冻结的 `edgeone_contract_mock.py`（SHA-256 `28758705abef53c43f1d15e62aaeb5dc7a6e21171d372f53176d35eda63f2e12`），未改变该文件或其契约。扩展只设置源站/组初始主备与公开入口状态。

官方依据：[OriginInfo、OriginRecord](https://cloud.tencent.com/document/api/1552/80721) 都允许 IPv4 和 IPv6 源站；[ModifyAccelerationDomain](https://cloud.tencent.com/document/api/1552/86335) 列出独立的 `OriginInfo` 和 `IPv6Status`，说明后者不传则沿用原配置。IPv6 入口为开或关都不应被本次改源动作重置；不据此推断真实 CDN 传播或流量通达性。依据 [ModifyOriginGroup](https://cloud.tencent.com/document/api/1552/80592)，新记录集合会覆盖旧记录集合，所以组切换权重实验同时核对原组/原记录仍存在。

8 个组合：单源直连/同组权重，IPv4→IPv6/IPv6→IPv4，入口 IPv6 开/关。每个组合先读真实 adapter 的云状态，再发该 adapter 的实际写请求，再重读确认目标变化；另直接验入口状态与原回源协议/端口不变，组权重实验保留组 HostHeader、域名关联和两条记录。真实网络流量、生产权限及厂商签名互通不在此验收内。

`cargo test --locked official_edgeone_origin_families_are_independent_of_ingress -- --nocapture`
