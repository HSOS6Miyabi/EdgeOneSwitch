# 云平台接入指南

[返回项目首页](../README.md) · [监视与切换](monitoring.md)

## 1. 通用流程

OriginPilot 管理云端已经存在的加速实例和普通公网 DNS 记录。CDN 用户先在供应商控制台创建实例、绑定域名、完成证书配置并设置普通源站；普通 DNS 用户先核对目标 Zone，再在站点编辑器选择相应供应商；自动模式与 DDNS 可以管理已存在或经确证缺失的记录。

同一网站可绑定多个供应商，每个实例独立保存凭据、候选源站、健康策略及运行状态。网站分组用于集中查看，不会自动修改其他实例的配置。普通 DNS 记录可作为同一网站的独立管理实例。

1. 在云控制台确认目标实例的加速域名、资源 ID、当前源站、回源协议、端口和 Host。
2. 创建专用访问凭据，按下文的 API 动作授予最低必要权限，并尽可能将资源范围限定为目标加速实例。
3. 在 WebUI 选择供应商，填写资源标识、域名及凭据；依次配置主源站及备用源站。
4. 以模拟模式保存配置，在报告页面执行“查询云端”和“立即检查源站”，核对返回的源站及所有健康状态。模拟模式不会修改云端。
5. 使用测试实例完成故障及回切演练后，再启用正式实例的自动模式。保存自动模式配置时，程序先核对云端；已有源站或普通 DNS 记录的当前值须属于候选列表。普通 DNS 记录若经完整的限定范围查询确证缺失，则可按[运维说明](dns-rollout.md)登记等待自动创建。
6. 后续编辑配置时，凭据字段均留空可保留已有加密凭据；更改供应商须重新填写对应凭据。

直接源站模式面向单个实际回源地址的实例。八种加速服务及四种普通 DNS 供应商还支持 [本地源站组](origin-groups.md)，控制器根据组级健康状态与优先级选择一个实际成员，通过相同的普通源站接口写入云端。EdgeOne 另有原生源站组管理模式。直接源站模式下，每个实例可维护 2–16 个候选源站。云平台原生的源站组、按路径分流、负载均衡及其他复杂回源策略不在直接源站适配器的管理范围内。若已有复杂配置，先核实其与普通回源地址的关系，避免其他规则覆盖切换结果。不同平台对复杂配置的自动识别范围不同，操作前仍需在供应商控制台检查。

## 2. 腾讯云 EdgeOne

| 项目 | 配置 |
| --- | --- |
| 云平台 | 腾讯云 EdgeOne |
| 加速域名 | 已绑定在 EdgeOne 站点内的域名 |
| ZoneId | zone- 开头的站点 ID |
| 回源 Host | 可选；留空时使用读取到的原配置 |
| AccessKey / SecretId | CAM 子账号 SecretId |
| SecretKey / AccessKeySecret | 对应 SecretKey |
| 查询动作 | teo:DescribeAccelerationDomains |
| 修改动作 | teo:ModifyAccelerationDomain |

使用 TC3 签名访问 teo.tencentcloudapi.com，API 版本为 2022-09-01。当前支持 IP_DOMAIN 类型的普通 IPv4、IPv6 和域名源站；旧版 BackupOrigin 配置会被拒绝。已有原生负载均衡、源站组或规则引擎改写回源的站点，应先确认实际回源方式；直接源站模式只修改域名的普通源站配置；组模式支持直接引用的同站点源站组，见 [源站组指南](origin-groups.md)。

在腾讯云 CAM 中为专用账号授权上述动作；使用 CAM 控制台的策略生成器确认具体资源权限。直接源站或本地源站组模式通过 `OriginInfo` 更新普通源站，并保留读取到的 `HostHeader`（若填写独立回源 Host，则使用指定值）；回源协议保持原设置，可为每个候选源站分别设置 HTTP 和 HTTPS 回源端口。原生整组切换在 `OriginInfo` 中仅提交源站类型和目标组 ID，不携带 `HostHeader`；原生组内权重切换通过 `ModifyOriginGroup` 更新完整成员列表，保留 HTTP 类型组已有的 `HostHeader`。两种原生组模式都需要 `teo:DescribeOriginGroup`，组内权重切换还需 `teo:ModifyOriginGroup`。

官方文档：[查询加速域名](https://cloud.tencent.com/document/api/1552/86336)、[修改加速域名](https://cloud.tencent.com/document/api/1552/86335)、[查询源站组](https://cloud.tencent.com/document/api/1552/80594)、[修改源站组](https://cloud.tencent.com/document/api/1552/80592)。

## 3. 腾讯云经典 CDN

| 项目 | 配置 |
| --- | --- |
| 云平台 | 腾讯云 CDN |
| 加速域名 | CDN 控制台中已创建的域名 |
| 回源 Host | 可选 |
| 凭据 | CAM SecretId / SecretKey |
| 查询动作 | cdn:DescribeDomainsConfig |
| 修改动作 | cdn:UpdateDomainConfig |

API 地址为 cdn.tencentcloudapi.com，版本为 2018-06-06。普通单 IPv4 或域名源站受支持。适配器拒绝检测到的备用源站、分路径源站及分地区源站配置，修改时保留原有 Origin 对象中的回源协议、Host 和端口等字段。

候选源站地址仅填写 IP 或域名。IPv4 源站可单独填写回源端口；权重及未指定的端口沿用云端设置，包括省略端口的 `IP::权重` 格式。设置自定义端口要求云端回源协议为固定 HTTP 或 HTTPS。读取云端配置时会检查所有候选源站与现有回源属性的兼容性。若已有 IP 权重配置而计划切换到域名，先调整为兼容的普通源站配置。当前不支持此平台的 IPv6 回源。

官方文档：[DescribeDomainsConfig](https://cloud.tencent.com/document/api/228/41117)、[UpdateDomainConfig](https://cloud.tencent.com/document/api/228/41116)。

## 4. 阿里云 ESA

| 项目 | 配置 |
| --- | --- |
| 云平台 | 阿里云 ESA |
| 加速域名 | 记录对应的完整域名 |
| RecordId | ESA DNS 记录的数字 ID |
| ESA 区域 | 中国内地（cn-hangzhou）或国际站（ap-southeast-1） |
| 凭据 | RAM AccessKey ID / AccessKey Secret |
| 查询动作 | esa:GetRecord |
| 修改动作 | esa:UpdateRecord |

使用对应区域的 ESA API 地址及 2024-09-10 版本。须使用已启用代理加速的普通单地址记录。记录 ID、域名和代理状态均需匹配。A 记录和当前适配器支持的 A/AAAA 混合记录使用单 IPv4；AAAA 记录使用单 IPv6；CNAME 记录使用域名。候选源站必须兼容现有记录类型，切换不改变代理状态或记录类型。

资源发现仅列出已启用代理加速的普通单地址记录。对象存储、源地址池、多地址记录、负载均衡和 VPC 隧道路由均不在支持范围内。若业务通过 ESA 规则改写回源，请确认普通记录仍是实际回源依据。

切换视频图片业务的源站时，程序将 `GetRecord` 返回的 `BizName=image_video` 转换为 `UpdateRecord` 使用的 `video_image`。当 `Ttl` 为 1（自动）或 30 至 86400 秒时，程序会在更新请求中保留该值。其他情况下省略此参数。

官方文档：[GetRecord](https://help.aliyun.com/zh/edge-security-acceleration/esa/api-esa-2024-09-10-getrecord)、[UpdateRecord](https://help.aliyun.com/zh/edge-security-acceleration/esa/api-esa-2024-09-10-updaterecord)。

## 5. 阿里云经典 CDN

| 项目 | 配置 |
| --- | --- |
| 云平台 | 阿里云 CDN |
| 加速域名 | CDN 控制台中的已创建域名 |
| 凭据 | RAM AccessKey ID / AccessKey Secret |
| 查询动作 | cdn:DescribeCdnDomainDetail |
| 修改动作 | cdn:ModifyCdnDomain |

使用 cdn.aliyuncs.com，API 版本为 2018-05-10。本适配器只支持单个启用的普通 IPv4 或域名源站，不支持单个纯 IPv6 或 IPv4/IPv6 多源配置。通过 Sources 参数修改目标地址和已指定的回源端口，保留优先级和权重。设置端口时还查询 DescribeCdnDomainConfigs，拒绝存在独立回源端口或协议规则的配置。既有多源站配置将被拒绝；OSS 和其他特殊源站不受支持。

官方文档：[DescribeCdnDomainDetail](https://help.aliyun.com/zh/cdn/developer-reference/api-cdn-2018-05-10-describecdndomaindetail)、[ModifyCdnDomain](https://help.aliyun.com/zh/cdn/developer-reference/api-cdn-2018-05-10-modifycdndomain)。

## 6. Cloudflare

| 项目 | 配置 |
| --- | --- |
| 云平台 | Cloudflare |
| 加速域名 | 例如 www.example.com |
| Zone ID | 站点的 32 位十六进制 ID |
| 凭据 | API Token，仅填写 Token 字段 |
| 权限 | 目标 Zone 的 DNS Write（控制台可能称为 DNS Edit） |
| 查询 | GET /client/v4/zones/{zone_id}/dns_records |
| 修改 | PATCH /client/v4/zones/{zone_id}/dns_records/{dns_record_id} |

在 Cloudflare 控制台打开目标站点的概览，取得 Zone ID。进入 DNS 记录页面，确保目标加速域名仅有一个启用代理的普通 A、AAAA 或 CNAME 记录。其他验证用途的 TXT 记录不需要删除。创建仅作用于目标 Zone 的 API Token；无需全局 API Key。

控制器按加速域名查询记录，并根据现有记录类型检查所有候选地址。A 记录使用 IPv4 地址，AAAA 记录使用 IPv6 地址，CNAME 记录使用域名。切换时仅更新记录内容，并保持 `proxied=true`。如果查询结果中包含同名负载均衡记录，或目标记录使用私有路由、指向 [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/routing-to-tunnel/dns/)、受子域委派影响，程序会停止自动修改。

不要对同一域名同时启用其他修改实际回源的控制器、Cloudflare Load Balancing、Tunnel 或改写源站的 Origin Rules。本适配器不管理这些功能，也不会自动遍历所有规则以验证它们。若目标是 Cloudflare 专有的负载均衡器或 Tunnel 地址，请使用其对应管理方式。

官方文档：[List DNS Records](https://developers.cloudflare.com/api/dns/records/methods/list/)、[Update DNS Record](https://developers.cloudflare.com/api/dns/records/methods/edit/)、[创建 API Token](https://developers.cloudflare.com/fundamentals/api/get-started/create-token/)。

## 7. AWS CloudFront

| 项目 | 配置 |
| --- | --- |
| 云平台 | AWS CloudFront |
| Distribution ID | 目标分配的 ID |
| 加速域名 | 分配绑定的自定义域名（Aliases） |
| 凭据 | IAM Access Key ID / Secret Access Key |
| 查询动作 | cloudfront:GetDistributionConfig |
| 修改动作 | cloudfront:UpdateDistribution |

当前适配器使用国际站 CloudFront API、AWS SigV4 及 us-east-1 签名区域。仅支持长期 IAM Access Key；临时 STS Session Token 尚未接入。候选源站均需为域名，且分配须启用并包含填写的自定义加速域名、一个普通 Custom Origin。S3、VPC 源站、Origin Access Control、原生 Origin Group 不受支持。

可以使用以下 IAM 策略作为模板，将 ACCOUNT_ID、DISTRIBUTION_ID 替换成自己账号和分配的实际标识，并按 IAM 控制台的权限验证结果调整：

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": [
      "cloudfront:GetDistributionConfig",
      "cloudfront:UpdateDistribution"
    ],
    "Resource": "arn:aws:cloudfront::ACCOUNT_ID:distribution/DISTRIBUTION_ID"
  }]
}
```

控制器读取 DistributionConfig XML 及 ETag，只替换唯一普通源站的 DomainName，保留其他配置，然后使用 If-Match 提交更新。收到 HTTP 412 时重新查询，不使用旧版本强制覆盖。CloudFront 更新成功后仍需时间部署到边缘节点，应观察公网监视结果。

官方文档：[GetDistributionConfig](https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_GetDistributionConfig.html)、[UpdateDistribution](https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_UpdateDistribution.html)。

## 8. 华为云 CDN

| 项目 | 配置 |
| --- | --- |
| 云平台 | 华为云 CDN |
| 加速域名 | 已创建的 CDN 加速域名 |
| 企业项目 ID | 可选；填写目标资源所属项目 |
| 回源 Host | 可选 |
| 凭据 | IAM AK/SK |
| 查询 | ShowDomainFullConfig |
| 修改 | UpdateDomainFullConfig |

访问 cdn.myhuaweicloud.com，使用 SDK-HMAC-SHA256 签名。支持单 IPv4 或域名普通源站；检测到高级回源规则或多个源站时拒绝修改。发送 sources 配置，保留支持的源站端口、权重、优先级和 Host，不主动提交缓存或 HTTPS 等其他配置项。

IAM 授权时在官方接口文档的授权信息中查看 cdn:configuration:queryDomains 和 cdn:configuration:modifyOriginConfInfo，以及后者所依赖的授权项。将授权限定到目标域名或企业项目。API 对签名、企业项目及依赖权限的具体要求以所属账号环境为准。

官方文档：[ShowDomainFullConfig](https://support.huaweicloud.com/api-cdn/ShowDomainFullConfig.html)、[UpdateDomainFullConfig](https://support.huaweicloud.com/api-cdn/UpdateDomainFullConfig.html)。

## 9. bunny.net

| 项目 | 配置 |
| --- | --- |
| 云平台 | bunny.net |
| Pull Zone ID | 数字 ID |
| 加速域名 | 已绑定在该 Pull Zone 中的域名 |
| 凭据 | API Key，仅填写密钥字段 |
| 查询 | GET https://api.bunny.net/pullzone/{id} |
| 修改 | POST https://api.bunny.net/pullzone/{id} |

在 bunny.net 控制台创建普通 HTTP/HTTPS Pull Zone，取得数字 ID 和能读取、更新该 Pull Zone 的 API Key。目标 Pull Zone 必须已启用，且 API 返回的 OriginType 为 0（普通 URL 源站）。控制器修改 OriginUrl 的主机及已指定的端口，保留协议和路径；候选源站可以使用 IP 或域名。原 URL 不得包含用户凭据、查询参数和片段。

DNS 加速、Storage Zone、Load Balancer、Push Zone、Stream Library、特殊源站、AWS 回源签名、脚本和修改回源的边缘规则不属于普通 Pull Zone 管理范围。资源发现仅列出符合普通 URL 源站要求的 Pull Zone。程序对可识别的特殊配置执行检查；部署者应另外核对该 Pull Zone 的 Edge Rules。API Key 可能具有较广的账号权限，应限制其存储与使用范围。

官方文档：[Get Pull Zone](https://bunny.net/docs/api-reference/core/pull-zone/get-pull-zone)、[Update Pull Zone](https://bunny.net/docs/api-reference/core/pull-zone/update-pull-zone)。

## 10. 多 CDN 独立监视

假设同一网站分别使用腾讯云 EdgeOne 和 AWS CloudFront，且通过外部 DNS 按区域分配流量。在每个加速实例的 WebUI 中填写相同的公网监视 URL 和各自的 CDN 专用接入 CNAME，检查时程序将原 URL 主机保留为 HTTP Host、TLS SNI 和证书验证名称，连接至该 CDN 接入地址解析出的 IP。

CloudFront 接入地址示例 d123example.cloudfront.net；EdgeOne 接入地址使用控制台分配的 CNAME。不能填写相同的公网域名作为专用接入地址，也不要将源站地址当作 CDN 地址。

两套实例均可使用相同的物理主备源站，CloudFront 实例需使用对应的源站域名。实例独立执行切换，因此不同 CDN 的配置下发时间、错误和当前源站可能暂时不同。

## 11. 普通公网 DNS

在相同的站点编辑器中选择下表的 DNS 供应商，填写完整解析域名（例如 `www.example.com`），选择记录类型并配置候选源站。按名称登记、创建权限及异常处理见 [普通 DNS 与 DDNS 运维说明](dns-rollout.md)。直接修改 DNS 记录与本地源站组均使用现有健康检查、优先级和回切机制。

| 供应商 | 资源标识 | 凭据 | 查询接口 | 更新接口 |
| --- | --- | --- | --- | --- |
| Cloudflare DNS | Zone ID、记录 ID | 目标 Zone 的 DNS Edit（API: DNS Write）及 Load Balancers Read | List Zones、List DNS Records、List Zone Load Balancers | PATCH DNS Record |
| 腾讯云 DNSPod | 主域名、RecordId | SecretId / SecretKey | DescribeDomainList、DescribeRecordList | ModifyRecordFields |
| 阿里云云解析 DNS | 主域名、RecordId | AccessKey ID / Secret | DescribeDomains、DescribeDomainRecords | UpdateDomainRecord |
| AWS Route 53 | Hosted Zone ID、记录类型 | IAM Access Key | ListHostedZones、GetHostedZone、ListResourceRecordSets | ChangeResourceRecordSets |

- 支持单值 A、AAAA、CNAME，所有候选源站必须与所选记录类型一致。站点编辑器中为根域和子域都填写完整域名；需相对主机记录的接口会将根域转为 `@`。[Route 53 根域不能设普通 CNAME](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/ResourceRecordTypes.html#CNAMEFormat)，可使用普通 A 或 AAAA；本适配器不管理 AWS Alias。
- Cloudflare DNS 只管理未开启代理的记录，允许同一名称分别管理一条 A 和一条 AAAA 记录；默认拒绝同名同类型多条记录；开启实例的 `allow_overwrite` 后，允许按指定记录 ID 更新 A/AAAA 记录，保留其他记录。任一同名地址记录开启代理或存在特殊路由时仍拒绝更新。已开启代理的记录使用原有 Cloudflare 供应商。
- Cloudflare DNS 更新已有记录或自动创建前都会读取目标 Zone 完整的同名记录与[负载均衡列表](https://developers.cloudflare.com/api/load-balancers/account/methods/list/)。读取无权限、结果不完整、同名 Load Balancer（含灰云或停用）存在时停止自动写入。Cloudflare DNS 更新只提交 `content`，保留原 TTL（包括 `1` 即自动）；若返回 TTL 与原值不符，不判为更新确认成功。已代理 Cloudflare 供应商不受此额外权限要求影响。
- DNSPod 和阿里云 DNS 只管理默认解析线路内的普通记录。若同名同类型存在多条启用记录，默认拒绝更新；开启 `allow_overwrite` 后，仅修改指定记录 ID 对应的普通 A/AAAA 记录。DNSPod 已配置权重或服务商健康监控的记录，以及阿里云 DNS 已锁定或启用权重负载均衡的记录不在管理范围内。
- Route 53 仅支持 AWS 国际站的公网 Hosted Zone、简单路由和单值记录集，不支持 Alias、原生健康检查或其他路由策略。更新采用同一事务内删除原记录集、创建新记录集的方式，保留名称、类型和 TTL。
- DNSPod 使用 TC3-HMAC-SHA256（API 2021-03-23），仅修改 `value` 字段。阿里云 DNS 使用 ACS3-HMAC-SHA256（API 2015-01-09），提交原主机记录、线路和 TTL。Cloudflare 仅提交 `content`。Route 53 使用 AWS Signature Version 4（`us-east-1/route53`）。
- 使用专用、限定资源范围的访问凭据。资源发现所需的列表权限可按实际使用情况授予；执行自动切换需要目标记录的查询与修改权限。
- TTL 和 DNS 缓存会影响真实客户端观察到变更的时间。云 API 重新读取到目标值表示管理配置已更新；这不表示全球递归解析器缓存已失效。公网监视按解析结果访问域名，不配置 CDN 专用接入地址。每个候选源站的独立 HTTP/HTTPS 检查仍保留 Host 与 TLS SNI。

官方接口：

- [Cloudflare DNS Records](https://developers.cloudflare.com/api/dns/records/)
- [DNSPod DescribeRecordList](https://cloud.tencent.com/document/api/1427/56166)、[ModifyRecordFields](https://cloud.tencent.com/document/api/1427/83364)
- [阿里云 DNS API 概览](https://www.alibabacloud.com/help/zh/dns/api-alidns-2015-01-09-overview)、[官方 Go SDK](https://github.com/alibabacloud-go/alidns-20150109)
- [Route 53 ListResourceRecordSets](https://docs.aws.amazon.com/Route53/latest/APIReference/API_ListResourceRecordSets.html)、[ChangeResourceRecordSets](https://docs.aws.amazon.com/Route53/latest/APIReference/API_ChangeResourceRecordSets.html)

## 12. 供应商特有的回源端口和 DNS 记录类型

| 供应商 | 每个候选源站的可选回源端口 | API 字段 |
| --- | --- | --- |
| EdgeOne（直接源站、本地源站组） | HTTP、HTTPS | HttpOriginPort、HttpsOriginPort |
| 腾讯云 CDN（IPv4） | 回源端口 | Origin.Origins 的 IP:端口[:权重] |
| 阿里云 CDN | 回源端口 | Sources.port |
| 华为云 CDN | HTTP、HTTPS | sources.http_port、sources.https_port |
| AWS CloudFront | HTTP、HTTPS（80、443 或 1024–65535） | CustomOriginConfig.HTTPPort、HTTPSPort |
| bunny.net | 回源端口 | OriginUrl 的端口部分 |

端口留空时保留云端设置。同一端口字段须为所有候选源站填写，或全部留空。启用自动切换前，当前云端源站的端口须与对应候选项一致；切换确认时同时检查地址和已配置的端口。回源协议维持供应商现有设置，独立健康检查的协议和端口由健康检查 URL 指定。ESA 的自定义端口列表以及 Cloudflare 的 Origin Rules 仍由原平台独立配置，原生 EdgeOne 源站组的端口也由供应商管理。

所有普通 DNS 供应商均提供显式的 A、AAAA、CNAME 选择，资源发现会导入记录类型。A 仅接受 IPv4，AAAA 仅接受 IPv6，CNAME 仅接受域名。旧版配置自动根据原候选地址推导类型。DNS 记录类型在切换时保持不变，不设置 CDN 回源端口。

官方文档：[EdgeOne 修改加速域名](https://cloud.tencent.com/document/product/1552/86335)、[腾讯云 CDN Origin 数据结构](https://cloud.tencent.com/document/api/228/30987)、[阿里云 CDN 回源端口及协议配置](https://help.aliyun.com/zh/cdn/user-guide/configure-the-origin-protocol-policy/)、[CloudFront Origin settings](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/DownloadDistValuesOrigin.html)、[华为云 CDN 修改域名配置](https://support.huaweicloud.com/api-cdn/UpdateDomainFullConfig.html)。
