use crate::model::{canonical_target, Config, Credentials, Provider};
use anyhow::{anyhow, bail, ensure, Result};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use reqwest::{Client, Method};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const RFC3986: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'_').remove(b'.').remove(b'~');
fn sha(data: &[u8]) -> String { hex::encode(Sha256::digest(data)) }
fn mac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut h = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts arbitrary key lengths"); h.update(data); h.finalize().into_bytes().to_vec()
}
fn encoded_query(params: &BTreeMap<String,String>) -> String {
    params.iter().map(|(k,v)| format!("{}={}",utf8_percent_encode(k,RFC3986),utf8_percent_encode(v,RFC3986))).collect::<Vec<_>>().join("&")
}
fn safe_code(s: &str) -> String { s.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c,'.'|'_'|'-')).take(120).collect() }
fn transport_error(e: reqwest::Error) -> anyhow::Error { if e.is_timeout() { anyhow!("云 API 请求超时") } else { anyhow!("云 API 网络请求失败") } }
fn request_id(v: &Value) -> Result<String> {
    let id = v.get("RequestId").and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or_else(|| anyhow!("云 API 未返回 RequestId"))?;
    Ok(safe_code(id))
}

fn tc3_authorization(host: &str, action: &str, body: &str, creds: &Credentials, time: DateTime<Utc>) -> String {
    let date = time.format("%Y-%m-%d").to_string();
    let signed = "content-type;host;x-tc-action";
    let canonical = format!("POST\n/\n\ncontent-type:application/json; charset=utf-8\nhost:{host}\nx-tc-action:{}\n\n{signed}\n{}",action.to_ascii_lowercase(),sha(body.as_bytes()));
    let scope = format!("{date}/teo/tc3_request");
    let to_sign = format!("TC3-HMAC-SHA256\n{}\n{scope}\n{}",time.timestamp(),sha(canonical.as_bytes()));
    let secret_date = mac(format!("TC3{}",creds.secret_key).as_bytes(),date.as_bytes());
    let secret_service = mac(&secret_date,b"teo"); let secret_sign = mac(&secret_service,b"tc3_request");
    format!("TC3-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={}",creds.access_id,hex::encode(mac(&secret_sign,to_sign.as_bytes())))
}
async fn tencent(client: &Client, creds: &Credentials, action: &str, body: Value) -> Result<Value> {
    let host = "teo.tencentcloudapi.com"; let body = serde_json::to_string(&body)?; let time = Utc::now();
    let auth = tc3_authorization(host,action,&body,creds,time);
    let response = client.post(format!("https://{host}/")).header("content-type","application/json; charset=utf-8")
        .header("host",host).header("x-tc-action",action).header("x-tc-version","2022-09-01").header("x-tc-timestamp",time.timestamp().to_string()).header("authorization",auth).body(body).send().await.map_err(transport_error)?;
    let status = response.status(); let v: Value = response.json().await.map_err(|_| anyhow!("EO API 返回无效的 JSON（HTTP {}）",status.as_u16()))?;
    let payload = v.get("Response").ok_or_else(|| anyhow!("EO API 响应缺少 Response"))?;
    if let Some(e) = payload.get("Error") { bail!("EO API 错误：{}（RequestId: {}）",safe_code(e.get("Code").and_then(Value::as_str).unwrap_or("Unknown")),request_id(payload).unwrap_or_default()); }
    ensure!(status.is_success(),"EO API HTTP {}",status.as_u16()); request_id(payload)?; Ok(payload.clone())
}
fn acs3_authorization(method: &str, query: &str, headers: &BTreeMap<String,String>, creds: &Credentials) -> String {
    let canonical_headers = headers.iter().map(|(k,v)|format!("{k}:{}\n",v.trim())).collect::<String>();
    let signed = headers.keys().cloned().collect::<Vec<_>>().join(";");
    let canonical = format!("{method}\n/\n{query}\n{canonical_headers}\n{signed}\n{}",sha(b""));
    let to_sign = format!("ACS3-HMAC-SHA256\n{}",sha(canonical.as_bytes()));
    format!("ACS3-HMAC-SHA256 Credential={},SignedHeaders={signed},Signature={}",creds.access_id,hex::encode(mac(creds.secret_key.as_bytes(),to_sign.as_bytes())))
}
async fn alibaba(client: &Client, config: &Config, creds: &Credentials, method: Method, action: &str, params: BTreeMap<String,String>) -> Result<Value> {
    ensure!(matches!(config.region.as_str(),"cn-hangzhou"|"ap-southeast-1"),"ESA 区域无效");
    let host = format!("esa.{}.aliyuncs.com",config.region);
    let query = encoded_query(&params);
    let headers = BTreeMap::from([
        ("host".to_string(),host.clone()),("x-acs-action".into(),action.into()),("x-acs-version".into(),"2024-09-10".into()),
        ("x-acs-content-sha256".into(),sha(b"")),("x-acs-date".into(),Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()),("x-acs-signature-nonce".into(),uuid::Uuid::new_v4().to_string()),
    ]);
    let auth = acs3_authorization(method.as_str(),&query,&headers,creds);
    let mut request = client.request(method,format!("https://{host}/?{query}")).header("authorization",auth);
    for (k,v) in headers { request = request.header(k.as_str(),v); }
    let response = request.send().await.map_err(transport_error)?; let status = response.status();
    let value: Value = response.json().await.map_err(|_| anyhow!("ESA API 返回无效的 JSON（HTTP {}）",status.as_u16()))?;
    if !status.is_success() || value.get("Code").and_then(Value::as_str).is_some_and(|s| s != "200" && s != "Success" && !s.is_empty()) {
        bail!("ESA API 错误：{}（HTTP {}，RequestId: {}）",safe_code(value.get("Code").and_then(Value::as_str).unwrap_or("Unknown")),status.as_u16(),request_id(&value).unwrap_or_default());
    }
    request_id(&value)?; Ok(value)
}
#[derive(Debug, Clone)]
pub struct Observed { pub target: String, pub record_type: String, pub request_id: String, pub metadata: Value }

fn validate_esa_record(config: &Config, value: &Value) -> Result<Observed> {
    let record = value.get("RecordModel").ok_or_else(||anyhow!("ESA 响应缺少 RecordModel"))?;
    ensure!(record.get("Proxied").and_then(Value::as_bool)==Some(true),"ESA 记录尚未开启代理加速，拒绝修改");
    let name = record.get("RecordName").and_then(Value::as_str).unwrap_or("");
    ensure!(record.get("RecordId").and_then(Value::as_i64).is_some_and(|n|n.to_string()==config.record_id),"ESA 响应记录 ID 与配置不符");
    ensure!(canonical_target(name)==config.domain,"ESA RecordId 对应的域名与配置不符");
    let rtype = record.get("RecordType").and_then(Value::as_str).unwrap_or("");
    ensure!(matches!(rtype,"A"|"AAAA"|"A/AAAA"|"CNAME"),"ESA 仅支持普通 A/AAAA/CNAME 源站记录");
    let source_type = record.get("RecordSourceType").and_then(Value::as_str).unwrap_or("");
    ensure!(source_type.is_empty() || source_type.eq_ignore_ascii_case("domain"),"ESA 暂不支持对象存储、源地址池或负载均衡记录");
    for o in &config.origins {
        let ip = o.target.parse::<std::net::IpAddr>();
        ensure!(match rtype {"A"|"A/AAAA"=>ip.as_ref().is_ok_and(|v|v.is_ipv4()),"AAAA"=>ip.as_ref().is_ok_and(|v|v.is_ipv6()),"CNAME"=>ip.is_err(),_=>false},"ESA 源站地址与现有记录类型不匹配（A/AAAA 混合记录仅支持单个 IPv4）");
    }
    let target = record.pointer("/Data/Value").or_else(||record.pointer("/Data/value")).and_then(Value::as_str).ok_or_else(||anyhow!("ESA 记录缺少源站地址"))?;
    ensure!(!target.contains(','),"ESA 当前记录包含多个地址，拒绝覆盖");
    Ok(Observed { target:canonical_target(target),record_type:rtype.into(),request_id:request_id(value)?,metadata:record.clone() })
}

pub async fn read(client: &Client, config: &Config, creds: &Credentials) -> Result<Observed> {
    ensure!(!creds.access_id.is_empty() && !creds.secret_key.is_empty(),"尚未配置访问密钥");
    match config.provider {
        Provider::Edgeone => {
            let v = tencent(client,creds,"DescribeAccelerationDomains",json!({"ZoneId":config.zone_id,"Filters":[{"Name":"domain-name","Values":[config.domain],"Fuzzy":false}],"Limit":20})).await?;
            let rows = v.get("AccelerationDomains").and_then(Value::as_array).ok_or_else(||anyhow!("EO API 响应缺少域名列表"))?;
            let d = rows.iter().find(|d|d.get("DomainName").and_then(Value::as_str).is_some_and(|s|canonical_target(s)==config.domain)).ok_or_else(||anyhow!("EO 未找到目标加速域名"))?;
            let origin = d.get("OriginDetail").ok_or_else(||anyhow!("EO 响应缺少 OriginDetail"))?;
            ensure!(origin.get("OriginType").and_then(Value::as_str).is_some_and(|s|s.eq_ignore_ascii_case("IP_DOMAIN")),"EO 仅支持直接 IP/域名源站");
            ensure!(origin.get("BackupOrigin").and_then(Value::as_str).unwrap_or("").is_empty(),"EO 当前使用旧版备用源站配置，拒绝覆盖");
            let target = origin.get("Origin").and_then(Value::as_str).ok_or_else(||anyhow!("EO 缺少源站地址"))?;
            Ok(Observed { target:canonical_target(target),record_type:"IP_DOMAIN".into(),request_id:request_id(&v)?,metadata:origin.clone() })
        }
        Provider::Esa => {
            let v = alibaba(client,config,creds,Method::GET,"GetRecord",BTreeMap::from([("RecordId".into(),config.record_id.clone())])).await?;
            validate_esa_record(config,&v)
        }
    }
}

pub async fn write(client: &Client, config: &Config, creds: &Credentials, target: &str, observed: &Observed) -> Result<String> {
    ensure!(config.by_target(target).is_some(),"目标源站不在配置列表中");
    match config.provider {
        Provider::Edgeone => {
            let mut origin = json!({"OriginType":"IP_DOMAIN","Origin":target});
            // Preserve the explicitly configured Host header; protocol and port settings are not sent.
            let host = if config.origin_host.is_empty() { observed.metadata.get("HostHeader").and_then(Value::as_str).unwrap_or("") } else { &config.origin_host };
            if !host.is_empty() { origin["HostHeader"] = json!(host); }
            let v = tencent(client,creds,"ModifyAccelerationDomain",json!({"ZoneId":config.zone_id,"DomainName":config.domain,"OriginInfo":origin})).await?;
            request_id(&v)
        }
        Provider::Esa => {
            let mut params = BTreeMap::from([
                ("RecordId".into(),config.record_id.clone()),("Type".into(),observed.record_type.clone()),("Proxied".into(),"true".into()),("Data".into(),json!({"Value":target}).to_string()),
            ]);
            if observed.record_type=="CNAME" {params.insert("SourceType".into(),"Domain".into());}
            // Preserve the existing settings returned by GetRecord; only the origin value is changed.
            for k in ["BizName","HostPolicy","HttpPorts","HttpsPorts","Comment"] {
                if let Some(s) = observed.metadata.get(k).and_then(Value::as_str).filter(|s|!s.is_empty()) { params.insert(k.into(),s.into()); }
            }
            if let Some(ttl) = observed.metadata.get("Ttl").and_then(Value::as_i64) { params.insert("Ttl".into(),ttl.to_string()); }
            let v = alibaba(client,config,creds,Method::POST,"UpdateRecord",params).await?; request_id(&v)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn query_encoding() {
        assert_eq!(encoded_query(&BTreeMap::from([("Data".into(),"{\"Value\":\"a b.example\"}".into()),("RecordId".into(),"42".into())])),"Data=%7B%22Value%22%3A%22a%20b.example%22%7D&RecordId=42");
    }
    #[test]
    fn signing_stable() {
        let creds = Credentials{access_id:"test-id".into(),secret_key:"test-secret".into()};
        let t = DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z").unwrap().with_timezone(&Utc);
        let got = tc3_authorization("teo.tencentcloudapi.com","DescribeAccelerationDomains","{}",&creds,t);
        assert!(got.starts_with("TC3-HMAC-SHA256 Credential=test-id/2026-01-01/teo/tc3_request, SignedHeaders=content-type;host;x-tc-action, Signature="));
        assert_eq!(got.rsplit_once('=').unwrap().1.len(),64);
    }
}
