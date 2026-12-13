//! Adapters for additional CDN services. Only the selected ordinary origin is modified.
use super::*;
use crate::model::{url_host, valid_target};
use reqwest::Response;
use roxmltree::{Document, Node};
use std::{net::IpAddr, ops::Range};
use url::Url;

fn header_value(response:&Response, name:&str)->String {
    response.headers().get(name).and_then(|v|v.to_str().ok()).unwrap_or("").to_owned()
}
async fn json_response(response:Response, service:&str)->Result<Value> {
    let status=response.status();
    ensure!(status.is_success(),"{service} API HTTP {}",status.as_u16());
    response.json().await.map_err(|_|anyhow!("{service} API 返回无效 JSON"))
}
fn record_matches(typ:&str,target:&str)->bool {
    match typ {
        "A"=>target.parse::<IpAddr>().is_ok_and(|ip|ip.is_ipv4()),
        "AAAA"=>target.parse::<IpAddr>().is_ok_and(|ip|ip.is_ipv6()),
        "CNAME"=>valid_target(target)&&target.parse::<IpAddr>().is_err(),
        _=>false,
    }
}

fn cloudflare_record(config:&Config,record:&Value,trace:String)->Result<Observed>{
    let name=record.get("name").and_then(Value::as_str).unwrap_or("");
    let typ=record.get("type").and_then(Value::as_str).unwrap_or("");
    let record_id=record.get("id").and_then(Value::as_str).unwrap_or("");
    ensure!(canonical_target(name)==config.domain,"Cloudflare DNS 记录域名不符");
    ensure!(record_id.len()==32&&record_id.bytes().all(|b|b.is_ascii_hexdigit()),"Cloudflare DNS 记录 ID 无效");
    ensure!(record.get("proxied").and_then(Value::as_bool)==Some(true),"Cloudflare DNS 记录尚未启用代理加速");
    ensure!(record.get("private_routing").and_then(Value::as_bool)!=Some(true),"暂不支持 Cloudflare 私有网络回源");
    ensure!(!nonempty(record.pointer("/meta/shadowed_by"))&&record.pointer("/meta/is_glue").and_then(Value::as_bool)!=Some(true),"Cloudflare DNS 记录受委派影响");
    let raw=record.get("content").and_then(Value::as_str).unwrap_or("");
    ensure!(record_matches(typ,raw),"Cloudflare DNS 记录类型或源站格式无效");
    ensure!(config.managed_origins().all(|o|record_matches(typ,&o.target)),"所有候选源站必须与 Cloudflare 现有 DNS 记录类型一致");
    Ok(Observed{target:canonical_target(raw),record_type:typ.into(),request_id:trace,metadata:json!({"id":record_id})})
}
fn cloudflare_list(config:&Config,value:&Value,trace:String)->Result<Observed>{
    ensure!(value.get("success").and_then(Value::as_bool)==Some(true),"Cloudflare API 查询未成功");
    let rows=value.get("result").and_then(Value::as_array).ok_or_else(||anyhow!("Cloudflare 响应缺少 DNS 记录列表"))?;
    ensure!(value.pointer("/result_info/total_pages").and_then(Value::as_u64).is_none_or(|n|n<=1)&&
            value.pointer("/result_info/total_count").and_then(Value::as_u64).is_none_or(|n|n<=rows.len() as u64),"Cloudflare DNS 记录超过单页，拒绝修改");
    let matching:Vec<_>=rows.iter().filter(|r|r.get("name").and_then(Value::as_str).is_some_and(|n|canonical_target(n)==config.domain)&&matches!(r.get("type").and_then(Value::as_str),Some("A"|"AAAA"|"CNAME"))).collect();
    ensure!(matching.len()==1,"Cloudflare 仅支持同一域名具有一条普通代理源站记录的配置");
    cloudflare_record(config,matching[0],trace)
}
fn cloudflare_url(config:&Config)->String{
    format!("https://api.cloudflare.com/client/v4/zones/{}/dns_records",config.zone_id)
}
async fn cloudflare_read(client:&Client,config:&Config,creds:&Credentials)->Result<Observed>{
    let r=client.get(cloudflare_url(config)).query(&[("name.exact",config.domain.as_str()),("per_page","100"),("include_shadow_metadata","true")]).bearer_auth(&creds.secret_key).send().await.map_err(transport_error)?;
    let trace=header_value(&r,"cf-ray");
    cloudflare_list(config,&json_response(r,"Cloudflare").await?,trace)
}
async fn cloudflare_write(client:&Client,config:&Config,creds:&Credentials,target:&str,old:&Observed)->Result<String>{
    ensure!(record_matches(&old.record_type,target),"Cloudflare 目标源站与记录类型不符");
    let id=old.metadata.get("id").and_then(Value::as_str).ok_or_else(||anyhow!("缺少 Cloudflare 记录 ID"))?;
    ensure!(id.len()==32&&id.bytes().all(|b|b.is_ascii_hexdigit()),"Cloudflare DNS 记录 ID 无效");
    let r=client.patch(format!("{}/{id}",cloudflare_url(config))).bearer_auth(&creds.secret_key).json(&json!({"type":old.record_type,"content":target,"proxied":true})).send().await.map_err(transport_error)?;
    let trace=header_value(&r,"cf-ray");
    let v=json_response(r,"Cloudflare").await?;
    ensure!(v.get("success").and_then(Value::as_bool)==Some(true),"Cloudflare API 修改未成功");
    let actual=cloudflare_record(config,v.get("result").ok_or_else(||anyhow!("Cloudflare 响应缺少修改后的记录"))?,trace.clone())?;
    ensure!(actual.target==canonical_target(target)&&actual.metadata.get("id")==old.metadata.get("id"),"Cloudflare 返回的记录与切换请求不符");
    Ok(trace)
}

pub(super) const HUAWEI_HOST:&str="cdn.myhuaweicloud.com";
pub(super) fn huawei_signature(method:&str,path:&str,query:&str,body:&str,creds:&Credentials,date:&str)->String {
    let canonical=format!("{method}\n{}/\n{query}\ncontent-type:application/json\nhost:{HUAWEI_HOST}\nx-sdk-date:{date}\n\ncontent-type;host;x-sdk-date\n{}",path.trim_end_matches('/'),sha(body.as_bytes()));
    let sign=format!("SDK-HMAC-SHA256\n{date}\n{}",sha(canonical.as_bytes()));
    format!("SDK-HMAC-SHA256 Access={}, SignedHeaders=content-type;host;x-sdk-date, Signature={}",creds.access_id,hex::encode(mac(creds.secret_key.as_bytes(),sign.as_bytes())))
}
async fn huawei_request(client:&Client,config:&Config,creds:&Credentials,method:Method,body:String)->Result<Response>{
    let path=format!("/v1.1/cdn/configuration/domains/{}/configs",config.domain);
    let query=if config.zone_id.is_empty(){String::new()}else{encoded_query(&BTreeMap::from([("enterprise_project_id".into(),config.zone_id.clone())]))};
    let date=Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let auth=huawei_signature(method.as_str(),&path,&query,&body,creds,&date);
    let mut url=format!("https://{HUAWEI_HOST}{path}");
    if !query.is_empty(){url.push('?');url.push_str(&query);}
    client.request(method,url).header("content-type","application/json").header("host",HUAWEI_HOST).header("x-sdk-date",date).header("authorization",auth).body(body).send().await.map_err(transport_error)
}
fn huawei_origin(config:&Config,value:&Value,trace:String)->Result<Observed>{
    let cfg=value.get("configs").ok_or_else(||anyhow!("华为云 CDN 响应缺少 configs"))?;
    ensure!(!nonempty(cfg.get("flexible_origin")),"华为云 CDN 存在高级回源规则，拒绝覆盖");
    let sources=cfg.get("sources").and_then(Value::as_array).ok_or_else(||anyhow!("华为云 CDN 缺少源站列表"))?;
    ensure!(sources.len()==1,"华为云 CDN 仅支持单个普通源站");
    let source=&sources[0];
    let typ=source.get("origin_type").and_then(Value::as_str).unwrap_or("");
    let raw=source.get("origin_addr").and_then(Value::as_str).unwrap_or("");
    ensure!(matches!(typ,"ipaddr"|"domain")&&valid_target(raw),"华为云 CDN 源站类型不受支持");
    ensure!(if typ=="ipaddr"{raw.parse::<IpAddr>().is_ok_and(|ip|ip.is_ipv4())}else{raw.parse::<IpAddr>().is_err()},"华为云 CDN 源站地址类型不符");
    ensure!(config.managed_origins().all(|o|!o.target.parse::<IpAddr>().is_ok_and(|ip|ip.is_ipv6())),"华为云 CDN IPv6 源站暂不支持");
    let observed=Observed{target:canonical_target(raw),record_type:typ.into(),request_id:trace,metadata:source.clone()};
    for candidate in config.managed_origins() {huawei_payload(config,&candidate.target,&observed)?;}
    Ok(observed)
}
fn huawei_payload(config:&Config,target:&str,old:&Observed)->Result<Value>{
    ensure!(valid_target(target)&&!target.parse::<IpAddr>().is_ok_and(|ip|ip.is_ipv6()),"华为云 CDN 目标源站无效");
    let priority=old.metadata.get("priority").and_then(Value::as_u64).filter(|n|(1..=1000).contains(n)).ok_or_else(||anyhow!("华为云 CDN 原源站优先级无效"))?;
    let typ=if target.parse::<IpAddr>().is_ok(){"ipaddr"}else{"domain"};
    let mut source=json!({"origin_type":typ,"origin_addr":target,"priority":priority});
    for (field,max) in [("weight",100),("http_port",65535),("https_port",65535)] {
        if let Some(v)=old.metadata.get(field).filter(|v|!v.is_null()){
            ensure!(v.as_u64().is_some_and(|n|(1..=max).contains(&n)),"华为云 CDN 源站 {field} 参数无效");
            source[field]=v.clone();
        }
    }
    if let Some(v)=old.metadata.get("host_name").filter(|v|!v.is_null()){
        ensure!(v.is_string(),"华为云 CDN 回源 Host 格式无效");
        source["host_name"]=v.clone();
    }
    if !config.origin_host.is_empty(){source["host_name"]=json!(config.origin_host);}
    Ok(json!({"configs":{"sources":[source]}}))
}
async fn huawei_read(client:&Client,config:&Config,creds:&Credentials)->Result<Observed>{
    let r=huawei_request(client,config,creds,Method::GET,String::new()).await?;
    let trace=header_value(&r,"x-request-id");
    huawei_origin(config,&json_response(r,"华为云 CDN").await?,trace)
}
async fn huawei_write(client:&Client,config:&Config,creds:&Credentials,target:&str,old:&Observed)->Result<String>{
    let body=huawei_payload(config,target,old)?.to_string();
    let r=huawei_request(client,config,creds,Method::PUT,body).await?;
    let trace=header_value(&r,"x-request-id");
    ensure!(r.status().is_success(),"华为云 CDN API HTTP {}",r.status().as_u16());
    Ok(trace)
}

fn bunny_origin_url(raw:&str)->Result<Url>{
    let url=Url::parse(raw).map_err(|_|anyhow!("bunny.net 源站 URL 无效"))?;
    ensure!(matches!(url.scheme(),"http"|"https")&&url.username().is_empty()&&url.password().is_none()&&url.fragment().is_none()&&url.query().is_none(),"bunny.net 仅支持不含凭据、查询参数或片段的 HTTP/HTTPS 源站 URL");
    ensure!(valid_target(&url_host(&url)?),"bunny.net 源站地址无效");
    Ok(url)
}
fn bunny_special(value:Option<&Value>)->bool{
    value.is_some_and(|v|match v{Value::Null=>false,Value::Number(n)=>n.as_i64().is_none_or(|n|n>0),Value::String(s)=>!s.is_empty()&&s!="0"&&s!="00000000-0000-0000-0000-000000000000",_=>true})
}
pub(super) fn bunny_managed_origin(value:&Value)->Result<Url>{
    ensure!(value.get("OriginType").and_then(Value::as_u64)==Some(0),"bunny.net 仅支持普通 URL 源站（OriginType=0）");
    for field in ["StorageZoneId","EdgeScriptId","MiddlewareScriptId","MagicContainersAppId","MagicContainersEndpointId","LoadBalancerId"] {
        ensure!(!bunny_special(value.get(field)),"bunny.net 使用了特殊源站或脚本，拒绝修改");
    }
    ensure!(value.get("AWSSigningEnabled").and_then(Value::as_bool)!=Some(true),"bunny.net 使用了源站 AWS 签名，拒绝修改");
    if let Some(rules)=value.get("EdgeRules").and_then(Value::as_array){
        for rule in rules.iter().filter(|v|v.get("Enabled").and_then(Value::as_bool)==Some(true)){
            let changes_origin=|v:&Value|v.get("ActionType").and_then(Value::as_u64).is_some_and(|a|matches!(a,2|17|21|22|24|35|36));
            ensure!(!changes_origin(rule)&&!rule.get("ExtraActions").and_then(Value::as_array).is_some_and(|v|v.iter().any(changes_origin)),"bunny.net 存在修改回源的边缘规则，拒绝修改");
        }
    }
    bunny_origin_url(value.get("OriginUrl").and_then(Value::as_str).unwrap_or(""))
}
fn bunny_origin(config:&Config,value:&Value,trace:String)->Result<Observed>{
    ensure!(value.get("Id").and_then(Value::as_u64).is_some_and(|n|n.to_string()==config.record_id),"bunny.net Pull Zone ID 不符");
    ensure!(value.get("Enabled").and_then(Value::as_bool)==Some(true)&&value.get("Suspended").and_then(Value::as_bool)!=Some(true),"bunny.net Pull Zone 未启用");
    ensure!(value.get("Hostnames").and_then(Value::as_array).is_some_and(|rows|rows.iter().any(|v|v.get("Value").and_then(Value::as_str).is_some_and(|s|canonical_target(s)==config.domain))),"bunny.net Pull Zone 不包含指定加速域名");
    let u=bunny_managed_origin(value)?;
    Ok(Observed{target:canonical_target(&url_host(&u)?),record_type:"http-origin".into(),request_id:trace,metadata:json!({"OriginUrl":value["OriginUrl"]})})
}
fn bunny_payload(target:&str,old:&Observed)->Result<Value>{
    ensure!(valid_target(target),"bunny.net 目标源站无效");
    let raw=old.metadata.get("OriginUrl").and_then(Value::as_str).ok_or_else(||anyhow!("缺少 bunny.net 原源站 URL"))?;
    let mut url=bunny_origin_url(raw)?;
    let host=if target.parse::<IpAddr>().is_ok_and(|ip|ip.is_ipv6()){format!("[{target}]")}else{target.to_owned()};
    url.set_host(Some(&host)).map_err(|_|anyhow!("bunny.net 目标源站格式无效"))?;
    Ok(json!({"OriginUrl":url.as_str()}))
}
fn bunny_url(config:&Config)->String{format!("https://api.bunny.net/pullzone/{}",config.record_id)}
async fn bunny_read(client:&Client,config:&Config,creds:&Credentials)->Result<Observed>{
    let r=client.get(bunny_url(config)).header("AccessKey",&creds.secret_key).send().await.map_err(transport_error)?;
    let trace=header_value(&r,"x-request-id");
    bunny_origin(config,&json_response(r,"bunny.net").await?,trace)
}
async fn bunny_write(client:&Client,config:&Config,creds:&Credentials,target:&str,old:&Observed)->Result<String>{
    let r=client.post(bunny_url(config)).header("AccessKey",&creds.secret_key).json(&bunny_payload(target,old)?).send().await.map_err(transport_error)?;
    let trace=header_value(&r,"x-request-id");
    let v=json_response(r,"bunny.net").await?;
    let actual=bunny_origin(config,&v,trace.clone())?;
    ensure!(actual.target==canonical_target(target),"bunny.net 返回的源站与请求不符");
    Ok(trace)
}

pub(super) const AWS_HOST:&str="cloudfront.amazonaws.com";
fn aws_sign(method:&str,path:&str,headers:&BTreeMap<String,String>,body:&str,creds:&Credentials,date:&str)->String{aws_sign_query(method,path,"",headers,body,creds,date)}
pub(super) fn aws_sign_query(method:&str,path:&str,query:&str,headers:&BTreeMap<String,String>,body:&str,creds:&Credentials,date:&str)->String{
    let canonical_headers=headers.iter().map(|(k,v)|format!("{k}:{}\n",v.trim())).collect::<String>();
    let signed=headers.keys().cloned().collect::<Vec<_>>().join(";");
    let canonical=format!("{method}\n{path}\n{query}\n{canonical_headers}\n{signed}\n{}",sha(body.as_bytes()));
    let short=&date[..8];let scope=format!("{short}/us-east-1/cloudfront/aws4_request");
    let sign=format!("AWS4-HMAC-SHA256\n{date}\n{scope}\n{}",sha(canonical.as_bytes()));
    let k=mac(format!("AWS4{}",creds.secret_key).as_bytes(),short.as_bytes());
    let k=mac(&k,b"us-east-1");let k=mac(&k,b"cloudfront");let k=mac(&k,b"aws4_request");
    format!("AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={}",creds.access_id,hex::encode(mac(&k,sign.as_bytes())))
}
async fn aws_request(client:&Client,config:&Config,creds:&Credentials,method:Method,body:String,etag:Option<&str>)->Result<Response>{
    let path=format!("/2020-05-31/distribution/{}/config",config.zone_id);
    let date=Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let mut headers=BTreeMap::from([("host".into(),AWS_HOST.into()),("x-amz-content-sha256".into(),sha(body.as_bytes())),("x-amz-date".into(),date.clone())]);
    if method==Method::PUT{headers.insert("content-type".into(),"application/xml".into());}
    if let Some(tag)=etag{headers.insert("if-match".into(),tag.into());}
    let auth=aws_sign(method.as_str(),&path,&headers,&body,creds,&date);
    let mut req=client.request(method,format!("https://{AWS_HOST}{path}")).header("authorization",auth);
    for (k,v) in headers {req=req.header(k.as_str(),v);}
    req.body(body).send().await.map_err(transport_error)
}
fn xml_child<'a,'i>(node:Node<'a,'i>,name:&str)->Option<Node<'a,'i>>{
    node.children().find(|n|n.has_tag_name(name))
}
fn xml_origin(config:&Config,xml:&str)->Result<(String,Range<usize>)>{
    let doc=Document::parse(xml).map_err(|_|anyhow!("CloudFront 返回无效的 XML 配置"))?;
    let root=doc.root_element();
    ensure!(root.has_tag_name("DistributionConfig"),"CloudFront 响应缺少 DistributionConfig");
    ensure!(xml_child(root,"Enabled").and_then(|n|n.text())==Some("true"),"CloudFront 分配未启用");
    ensure!(xml_child(root,"Aliases").and_then(|n|xml_child(n,"Items")).is_some_and(|n|n.children().any(|v|v.has_tag_name("CNAME")&&v.text().is_some_and(|s|canonical_target(s)==config.domain))),"CloudFront 分配不包含指定的自定义加速域名");
    ensure!(xml_child(root,"OriginGroups").and_then(|n|xml_child(n,"Quantity")).and_then(|n|n.text()).is_none_or(|v|v=="0"),"CloudFront 存在原生源站组，拒绝修改");
    let items=xml_child(root,"Origins").and_then(|n|xml_child(n,"Items")).ok_or_else(||anyhow!("CloudFront 缺少源站列表"))?;
    let origins:Vec<_>=items.children().filter(|n|n.has_tag_name("Origin")).collect();
    ensure!(origins.len()==1,"CloudFront 仅支持单个普通自定义源站的分配");
    let origin=origins[0];
    ensure!(xml_child(origin,"CustomOriginConfig").is_some()&&xml_child(origin,"S3OriginConfig").is_none()&&xml_child(origin,"VpcOriginConfig").is_none(),"CloudFront 源站必须是普通自定义源站");
    ensure!(xml_child(origin,"OriginAccessControlId").and_then(|n|n.text()).is_none_or(|s|s.is_empty()),"CloudFront 源站已配置 Origin Access Control，拒绝修改");
    let origin_id=xml_child(origin,"Id").and_then(|n|n.text()).ok_or_else(||anyhow!("CloudFront 缺少 Origin ID"))?;
    ensure!(xml_child(root,"DefaultCacheBehavior").and_then(|n|xml_child(n,"TargetOriginId")).and_then(|n|n.text())==Some(origin_id),"CloudFront 默认缓存行为未指向该源站");
    let domain=xml_child(origin,"DomainName").ok_or_else(||anyhow!("CloudFront 缺少源站域名"))?;
    let text_node=domain.first_child().filter(|n|n.is_text()&&n.next_sibling().is_none()).ok_or_else(||anyhow!("CloudFront 源站 XML 格式无效"))?;
    let raw=text_node.text().unwrap_or("");
    let range=text_node.range();
    ensure!(valid_target(raw)&&raw.parse::<IpAddr>().is_err()&&xml.get(range.clone())==Some(raw),"CloudFront 源站域名格式无效");
    Ok((canonical_target(raw),range))
}
fn cloudfront_payload(config:&Config,target:&str,old:&Observed)->Result<String>{
    ensure!(valid_target(target)&&target.parse::<IpAddr>().is_err(),"CloudFront 自定义源站必须使用域名");
    let xml=old.metadata.get("xml").and_then(Value::as_str).ok_or_else(||anyhow!("CloudFront 缺少原始配置"))?;
    let (actual,range)=xml_origin(config,xml)?;
    ensure!(actual==old.target,"CloudFront 原始源站与读取结果不符");
    let mut output=xml.to_owned();output.replace_range(range,target);Ok(output)
}
async fn cloudfront_read(client:&Client,config:&Config,creds:&Credentials)->Result<Observed>{
    let r=aws_request(client,config,creds,Method::GET,String::new(),None).await?;
    let trace=header_value(&r,"x-amz-request-id");
    let etag=header_value(&r,"etag");
    ensure!(r.status().is_success(),"CloudFront API HTTP {}",r.status().as_u16());
    ensure!(!etag.is_empty(),"CloudFront 响应缺少 ETag");
    let xml=r.text().await.map_err(transport_error)?;
    let (target,_)=xml_origin(config,&xml)?;
    Ok(Observed{target,record_type:"custom".into(),request_id:trace,metadata:json!({"etag":etag,"xml":xml})})
}
async fn cloudfront_write(client:&Client,config:&Config,creds:&Credentials,target:&str,old:&Observed)->Result<String>{
    let etag=old.metadata.get("etag").and_then(Value::as_str).filter(|s|!s.is_empty()).ok_or_else(||anyhow!("CloudFront 缺少 ETag"))?;
    let r=aws_request(client,config,creds,Method::PUT,cloudfront_payload(config,target,old)?,Some(etag)).await?;
    if r.status().as_u16()==412 {bail!("CloudFront 配置已被其他操作修改，下次将重新读取配置");}
    ensure!(r.status().is_success(),"CloudFront API HTTP {}",r.status().as_u16());
    Ok(header_value(&r,"x-amz-request-id"))
}

pub(super) async fn read(client:&Client,config:&Config,creds:&Credentials)->Result<Observed>{
    match config.provider {
        Provider::Cloudflare=>cloudflare_read(client,config,creds).await,
        Provider::Cloudfront=>cloudfront_read(client,config,creds).await,
        Provider::HuaweiCdn=>huawei_read(client,config,creds).await,
        Provider::Bunny=>bunny_read(client,config,creds).await,
        _=>bail!("不支持的云平台"),
    }
}
pub(super) async fn write(client:&Client,config:&Config,creds:&Credentials,target:&str,old:&Observed)->Result<String>{
    match config.provider {
        Provider::Cloudflare=>cloudflare_write(client,config,creds,target,old).await,
        Provider::Cloudfront=>cloudfront_write(client,config,creds,target,old).await,
        Provider::HuaweiCdn=>huawei_write(client,config,creds,target,old).await,
        Provider::Bunny=>bunny_write(client,config,creds,target,old).await,
        _=>bail!("不支持的云平台"),
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn cloudflare_single_proxied_record(){
        let c=crate::tests::config();
        let record=json!({"id":"0123456789abcdef0123456789abcdef","name":c.domain,"type":"A","content":"192.0.2.1","proxied":true});
        let mut v=json!({"success":true,"result":[record.clone()],"result_info":{"total_pages":1,"total_count":1}});
        assert_eq!(cloudflare_list(&c,&v,"trace".into()).unwrap().target,"192.0.2.1");
        v["result"][0]["proxied"]=json!(false);assert!(cloudflare_list(&c,&v,String::new()).is_err());
        v["result"]=json!([record.clone(),record]);assert!(cloudflare_list(&c,&v,String::new()).is_err());
        assert!(!record_matches("A","2001:db8::1"));
        assert!(record_matches("CNAME","origin.example.net"));
    }
    #[test]
    fn huawei_only_updates_sources(){
        let c=crate::tests::config();
        let mut v=json!({"configs":{"sources":[{"origin_addr":"192.0.2.1","origin_type":"ipaddr","priority":70,"weight":10,"http_port":8080,"https_port":8443,"host_name":"backend.example.com"}],"cache_rules":[{"ttl":3600}],"flexible_origin":[]}});
        let o=huawei_origin(&c,&v,"id".into()).unwrap();
        let p=huawei_payload(&c,"backup.example.net",&o).unwrap();
        assert_eq!(p["configs"]["sources"][0]["origin_addr"],"backup.example.net");
        assert_eq!(p["configs"]["sources"][0]["origin_type"],"domain");
        assert_eq!(p["configs"]["sources"][0]["https_port"],8443);
        assert_eq!(p["configs"]["sources"][0]["host_name"],"backend.example.com");
        assert!(p["configs"].get("cache_rules").is_none());
        for (field,invalid) in [("weight",101),("http_port",0),("https_port",65536),("priority",0)]{
            let mut invalid_config=v.clone();
            invalid_config["configs"]["sources"][0][field]=json!(invalid);
            assert!(huawei_origin(&c,&invalid_config,String::new()).is_err());
        }
        v["configs"]["flexible_origin"]=json!([{"priority":1}]);assert!(huawei_origin(&c,&v,String::new()).is_err());
    }
    #[test]
    fn bunny_preserves_url_and_rejects_overrides(){
        let mut c=crate::tests::config();c.record_id="42".into();
        let mut v=json!({"Id":42,"OriginType":0,"Enabled":true,"Suspended":false,"Hostnames":[{"Value":c.domain}],"OriginUrl":"https://192.0.2.1:8443/prefix/","StorageZoneId":0,"LoadBalancerId":0,"EdgeRules":[]});
        let o=bunny_origin(&c,&v,String::new()).unwrap();
        assert_eq!(bunny_payload("192.0.2.2",&o).unwrap()["OriginUrl"],"https://192.0.2.2:8443/prefix/");
        assert_eq!(bunny_payload("2001:db8::1",&o).unwrap()["OriginUrl"],"https://[2001:db8::1]:8443/prefix/");
        for kind in [1,2,3,4,5,6,8,99]{
            v["OriginType"]=json!(kind);
            assert!(bunny_origin(&c,&v,String::new()).is_err());
            assert!(bunny_managed_origin(&v).is_err());
        }
        v.as_object_mut().unwrap().remove("OriginType");
        assert!(bunny_origin(&c,&v,String::new()).is_err());
        v["OriginType"]=json!(0);
        v["EdgeRules"]=json!([{"Enabled":true,"ActionType":2}]);assert!(bunny_origin(&c,&v,String::new()).is_err());
    }
    const CF_XML:&str=r#"<?xml version="1.0" encoding="UTF-8"?><DistributionConfig xmlns="http://cloudfront.amazonaws.com/doc/2020-05-31/"><CallerReference>original</CallerReference><Aliases><Quantity>1</Quantity><Items><CNAME>www.example.com</CNAME></Items></Aliases><Origins><Quantity>1</Quantity><Items><Origin><Id>backend</Id><DomainName>origin.example.net</DomainName><OriginPath>/content</OriginPath><CustomOriginConfig><HTTPPort>80</HTTPPort><HTTPSPort>443</HTTPSPort></CustomOriginConfig></Origin></Items></Origins><OriginGroups><Quantity>0</Quantity></OriginGroups><DefaultCacheBehavior><TargetOriginId>backend</TargetOriginId></DefaultCacheBehavior><Comment>origin.example.net</Comment><Enabled>true</Enabled></DistributionConfig>"#;
    #[test]
    fn cloudfront_preserves_every_other_xml_byte(){
        let c=crate::tests::config();
        let (target,_)=xml_origin(&c,CF_XML).unwrap();
        let o=Observed{target,record_type:"custom".into(),request_id:String::new(),metadata:json!({"xml":CF_XML,"etag":"E123"})};
        let changed=cloudfront_payload(&c,"backup.example.net",&o).unwrap();
        assert_eq!(changed,CF_XML.replace("<DomainName>origin.example.net</DomainName>","<DomainName>backup.example.net</DomainName>"));
        assert!(cloudfront_payload(&c,"192.0.2.1",&o).is_err());
        assert!(xml_origin(&c,&CF_XML.replace("<CNAME>www.example.com</CNAME>","<CNAME>other.example.com</CNAME>")).is_err());
        assert!(xml_origin(&c,&CF_XML.replace("<OriginGroups><Quantity>0","<OriginGroups><Quantity>1")).is_err());
    }
    #[test]
    fn signing_scopes(){
        let c=Credentials{access_id:"example".into(),secret_key:"test-secret".into()};
        let h=huawei_signature("GET","/v1.1/cdn/configuration/domains/www.example.com/configs","",&String::new(),&c,"20260101T000000Z");
        assert!(h.starts_with("SDK-HMAC-SHA256 Access=example, SignedHeaders=content-type;host;x-sdk-date, Signature="));
        assert_eq!(h.rsplit_once('=').unwrap().1.len(),64);
        let headers=BTreeMap::from([("host".into(),AWS_HOST.into()),("x-amz-date".into(),"20260101T000000Z".into())]);
        let a=aws_sign("GET","/2020-05-31/distribution/E123/config",&headers,"",&c,"20260101T000000Z");
        assert!(a.starts_with("AWS4-HMAC-SHA256 Credential=example/20260101/us-east-1/cloudfront/aws4_request, SignedHeaders=host;x-amz-date, Signature="));
        assert_eq!(a.rsplit_once('=').unwrap().1.len(),64);
    }
}
