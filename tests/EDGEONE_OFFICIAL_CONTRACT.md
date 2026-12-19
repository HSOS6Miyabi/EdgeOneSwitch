# Tencent EdgeOne 原生回源：独立离线验收契约

依据腾讯云中国站公开接口，不读被测源仓适配器来确定预期。文档标注版本均为 2022-09-01：

- [查询加速域名列表](https://cloud.tencent.com/document/api/1552/86336)
- [修改加速域名信息](https://cloud.tencent.com/document/api/1552/86335)
- [获取源站组列表](https://cloud.tencent.com/document/api/1552/80594)
- [修改源站组](https://cloud.tencent.com/document/api/1552/80592)
- [结构：OriginDetail / OriginInfo / OriginGroup / OriginRecord](https://cloud.tencent.com/document/api/1552/80721)
- [公共错误](https://cloud.tencent.com/document/api/1552/80729)

## 请求与响应约束

| 接口 | 本夹具的有效形状 | 云端输出 |
|---|---|---|
| DescribeAccelerationDomains | POST /，ZoneId，支持 AdvancedFilter 的 domain-name 精确查询 | Response.RequestId、TotalCount、AccelerationDomains，域名行含 OriginDetail |
| DescribeOriginGroup | POST /，ZoneId 或文档示例中的明确 origin-group-id，按 Offset/Limit 分页 | Response.RequestId、TotalCount、OriginGroups，分组行含 GroupId、Type、HostHeader、Records |
| ModifyOriginGroup | POST /，ZoneId、GroupId、Records 全量替换；每行 Record 地址不得带端口，IP_DOMAIN 支持 IPv4、IPv6、主机名；0–100 整数权重 | Response.RequestId；分组修改以再次查询确认 |
| ModifyAccelerationDomain | POST /，ZoneId、DomainName、OriginInfo；OriginType=ORIGIN_GROUP 则 Origin 是组 ID，且不能传 OriginInfo.HostHeader；IP_DOMAIN 才可传 HostHeader | Response.RequestId；关联修改以再次查询确认 |

夹具检查 X-TC-Action、X-TC-Version、X-TC-Timestamp、JSON 媒体类型及是否有认证头，不尝试认证真实账户、不比较签名。除专供测试读取的 GET /__fixture_state，拒绝其他方法和路径；只绑定动态 127.0.0.1 端口。展示在输出的样本域名、组 ID、IP 全为合成数据。

## 预期状态（是测试需求，不冒称厂商限制）

- “组内切换”：固定 PRIMARY（IPv4）→SECONDARY（IPv6）。读出两条记录；改权重须保留两个地址及其记录集合，不应更改组名称、组 HostHeader、入口 IPv6Status。后一次读取区别有正权重的实际活动源站和 0 权重备用。权重数据必须保护管理员未授权修改的其他设置。
- “整组切换”：加速域名从组 BLUE 换到组 GREEN；不应写原组记录，不应改变客户端 IPv6Status、回源协议和端口（这些既不是源站 IP 家族，也不属于本次修改）。直接源站方式也可从合成 IPv4 改 IPv6，不更改域名 ingress。
- 拒绝用例：记录全部 0、权重溢出、组关联携带 HostHeader 或错误站点；mock 用 Response.Error 嵌套，模拟已达腾讯 API 但操作被拒绝。另有已受理却读回尚未应用（stale）模式，不能被当成应用完成。
- 这里不证明厂商生产权限、传播时延、TC3 签名实现实际互通，或真实 IPv4/IPv6 网络流量。

## 夹具数据补充（请求协议不变）

初始冻结 SHA-256：文档 `1fac3c2f37e7d6cf88650a430848398883384eba487ee0981f50fe2d4e9e503e`；mock `c0c70e43003ce4151840aff1435bb2f1f8639dda77269fb633e7470a523f6738`。初始组返回沿用文档未关联示例中的空 `References`，但正例域名同时引用了该组，数据不自洽。按官方 [OriginGroupReference](https://cloud.tencent.com/document/api/1552/80721#OriginGroupReference) 在已关联的组只返回该加速域名的引用；另保留空引用和附加负载均衡引用为负例（应本地停写，未发修改请求）。整组正例配置同组双成员都可接流，避免和组内切换的“零权重备源”例混用，并保留组内有零权重整组应被拒绝的负例，0 权重不接流见同一页 OriginRecord。
修改组时省略 `HostHeader` 与空值都不配置 Host，依据 [ModifyOriginGroup](https://cloud.tencent.com/document/api/1552/80592)，所以带自定义 Host 的权重用例必须原样发回；此项只收紧、不放松。
