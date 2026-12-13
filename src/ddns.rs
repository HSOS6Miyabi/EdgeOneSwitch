//! Dynamic DNS for an existing ordinary A or AAAA record.
use crate::{App,db::Db,engine,model::{self,Config,Pending,Runtime,Event}};
use anyhow::{anyhow,ensure,Result};
use serde::{Deserialize,Serialize};
use std::{collections::BTreeSet,net::{IpAddr,SocketAddr},time::Duration};
use url::Url;

#[derive(Clone,Copy,Debug,Default,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum Family{#[default] Ipv4,Ipv6}
impl Family{
    pub fn record_type(self)->&'static str{match self{Self::Ipv4=>"A",Self::Ipv6=>"AAAA"}}
    fn matches(self,ip:IpAddr)->bool{
        match (self,ip){(Self::Ipv4,IpAddr::V4(_))=>true,(Self::Ipv6,IpAddr::V6(v))=>v.to_ipv4_mapped().is_none(),_=>false}
    }
}
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum Source{Interface,#[default] Preset,Website}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(default)]
pub struct Settings{
    pub family:Family,pub source:Source,pub interface:String,pub preset:String,pub url:String,pub pattern:String,pub allow_private:bool,
}
impl Default for Settings{
    fn default()->Self{Self{family:Family::Ipv4,source:Source::Preset,interface:String::new(),preset:"ipify".into(),url:String::new(),pattern:String::new(),allow_private:false}}
}
fn preset_url(preset:&str,family:Family)->Option<&'static str>{
    match (preset,family){
        ("ipify",Family::Ipv4)=>Some("https://api.ipify.org"),
        ("ipify",Family::Ipv6)=>Some("https://api6.ipify.org"),
        ("ipify_json",Family::Ipv4)=>Some("https://api.ipify.org?format=json"),
        ("ipify_json",Family::Ipv6)=>Some("https://api6.ipify.org?format=json"),
        ("icanhazip",Family::Ipv4)=>Some("https://ipv4.icanhazip.com"),
        ("icanhazip",Family::Ipv6)=>Some("https://ipv6.icanhazip.com"),
        _=>None
    }
}
fn website_url(raw:&str)->Result<Url>{
    ensure!(raw.len()<=2048,"DDNS 网站 URL 过长");
    let url=Url::parse(raw).map_err(|_|anyhow!("DDNS 网站 URL 无效"))?;
    ensure!(matches!(url.scheme(),"http"|"https")&&url.host().is_some()&&url.username().is_empty()&&url.password().is_none()&&url.fragment().is_none(),"DDNS 网站须使用不含凭据及片段的 HTTP(S) URL");
    ensure!(matches!(url.port_or_known_default(),Some(80|443)),"DDNS 网站仅支持 HTTP/HTTPS 标准端口");
    Ok(url)
}
fn preset_pattern(preset:&str)->&'static str{
    match preset{"ipify_json"=>r#""ip"\s*:\s*"(?P<ip>[^"]+)""#,_=>""}
}
fn compile(pattern:&str)->Result<Option<regex::Regex>>{
    ensure!(pattern.len()<=2048,"DDNS 正则表达式过长");
    if pattern.is_empty(){return Ok(None);}
    Ok(Some(regex::RegexBuilder::new(pattern).size_limit(1024*1024).build().map_err(|_|anyhow!("DDNS 正则表达式无效或过于复杂"))?))
}
impl Settings{
    pub fn validate(&mut self)->Result<()>{
        self.interface=self.interface.trim().into();self.url=self.url.trim().into();
        compile(&self.pattern)?;
        match self.source{
            Source::Interface=>{ensure!(!self.interface.is_empty()&&self.interface.len()<=256&&!self.interface.chars().any(char::is_control),"请输入有效的网卡名称");}
            Source::Preset=>{ensure!(preset_url(&self.preset,self.family).is_some(),"DDNS 网站预设无效");}
            Source::Website=>{website_url(&self.url)?;}
        }
        Ok(())
    }
    pub fn accepts(&self,ip:IpAddr)->bool{
        self.family.matches(ip)&&(engine::public_probe_ip(ip)||self.allow_private&&match ip{
            IpAddr::V4(v)=>v.is_private()||(v.octets()[0]==100&&(64..=127).contains(&v.octets()[1])),
            IpAddr::V6(v)=>v.is_unique_local(),
        })
    }
    fn extract(&self,text:&str,regex:Option<&regex::Regex>,out:&mut BTreeSet<IpAddr>){
        let mut add=|raw:&str|{if let Ok(ip)=raw.trim().parse::<IpAddr>(){if self.accepts(ip){out.insert(ip);}}};
        if let Some(re)=regex{
            for capture in re.captures_iter(text){
                let value=if re.capture_names().flatten().any(|n|n=="ip"){capture.name("ip")}else if re.captures_len()>1{capture.get(1)}else{capture.get(0)};
                if let Some(m)=value{add(m.as_str());}
            }
        }else{add(text);}
    }
}
fn unique(addresses:BTreeSet<IpAddr>)->Result<IpAddr>{
    ensure!(!addresses.is_empty(),"DDNS 未找到符合地址类型及范围要求的 IP");
    ensure!(addresses.len()==1,"DDNS 找到多个不同 IP，请指定更精确的网卡或正则表达式");
    Ok(*addresses.iter().next().expect("nonempty address set"))
}
async fn fetch_text(url:Url)->Result<String>{
    let host=model::url_host(&url)?;let port=url.port_or_known_default().ok_or_else(||anyhow!("DDNS 网站端口无效"))?;
    let addresses:Vec<SocketAddr>=match host.parse::<IpAddr>(){
        Ok(ip)=>vec![SocketAddr::new(ip,port)],
        Err(_)=>tokio::net::lookup_host((host.as_str(),port)).await.map_err(|_|anyhow!("DDNS 网站 DNS 解析失败"))?.collect()
    };
    ensure!(!addresses.is_empty()&&addresses.iter().all(|a|engine::public_probe_ip(a.ip())),"DDNS 网站须解析至公网地址");
    let mut builder=engine::client_builder();
    if host.parse::<IpAddr>().is_err(){builder=builder.resolve_to_addrs(&host,&addresses);}
    let client=builder.build()?;
    let mut response=client.get(url).header("cache-control","no-cache, no-store").send().await.map_err(|_|anyhow!("DDNS 网站请求失败"))?;
    ensure!(response.status().is_success(),"DDNS 网站 HTTP {}",response.status().as_u16());
    const LIMIT:usize=64*1024;
    ensure!(response.content_length().is_none_or(|n|n<=LIMIT as u64),"DDNS 网站响应超过 64 KiB");
    let mut body=Vec::new();
    while let Some(chunk)=response.chunk().await.map_err(|_|anyhow!("DDNS 网站响应读取失败"))?{
        ensure!(chunk.len()<=LIMIT-body.len(),"DDNS 网站响应超过 64 KiB");body.extend_from_slice(&chunk);
    }
    String::from_utf8(body).map_err(|_|anyhow!("DDNS 网站响应不是有效 UTF-8"))
}
async fn resolve_inner(settings:&Settings)->Result<IpAddr>{
    let pattern=if settings.source==Source::Preset&&settings.pattern.is_empty(){preset_pattern(&settings.preset)}else{&settings.pattern};
    let regex=compile(pattern)?;
    let mut addresses=BTreeSet::new();
    match settings.source{
        Source::Interface=>{
            let interfaces=tokio::task::spawn_blocking(if_addrs::get_if_addrs).await?.map_err(|_|anyhow!("无法读取本地网卡地址"))?;
            for interface in interfaces.iter().filter(|i|i.name==settings.interface){settings.extract(&interface.ip().to_string(),regex.as_ref(),&mut addresses);}
        }
        Source::Preset|Source::Website=>{
            let raw=if settings.source==Source::Preset{preset_url(&settings.preset,settings.family).ok_or_else(||anyhow!("DDNS 网站预设无效"))?}else{&settings.url};
            let body=fetch_text(website_url(raw)?).await?;
            settings.extract(&body,regex.as_ref(),&mut addresses);
        }
    }
    unique(addresses)
}
pub async fn resolve(settings:&Settings,timeout:u64)->Result<IpAddr>{
    tokio::time::timeout(Duration::from_secs(timeout),resolve_inner(settings)).await.map_err(|_|anyhow!("DDNS 地址获取超时"))?
}
fn record_error(site:&str,cfg:&Config,rt:&mut Runtime,events:&mut Vec<Event>,message:String){
    if rt.cloud_error!=message{events.push(Event::new(site,"ddns_error",message.clone()));}
    rt.cloud_error=message;rt.status="ddns_error".into();
    if rt.pending.as_ref().is_some_and(|p|model::now().saturating_sub(p.since)>=cfg.confirm_seconds as i64){
        if let Some(p)=rt.pending.take(){events.push(Event::new(site,"ddns_timeout","确认期限内无法读取 DNS 记录").transition(&p.from,&p.to,&p.request_id));}
    }
}
pub async fn cycle(app:&App,db:&Db,site:&str,cfg:&Config,rt:&mut Runtime,secret:&str,update:bool)->Result<()>{
    if !update&&rt.pending.is_none(){return Ok(());}
    if update{rt.last_cycle=model::now();}
    let settings=cfg.ddns.as_ref().ok_or_else(||anyhow!("DDNS 配置缺失"))?;
    let mut events=Vec::new();
    let desired=if rt.pending.is_some(){None}else{
        match resolve(settings,cfg.timeout).await{
            Ok(ip)=>Some(ip.to_string()),
            Err(e)=>{record_error(site,cfg,rt,&mut events,e.to_string());return db.commit(site,rt,&[],&events).await;}
        }
    };
    rt.last_cloud_attempt=model::now();
    let creds=app.vault.decode_credentials(site,secret)?;
    let observed=match engine::verify(app,cfg,&creds).await{
        Ok(o)=>o,
        Err(e)=>{record_error(site,cfg,rt,&mut events,e.to_string());return db.commit(site,rt,&[],&events).await;}
    };
    rt.observed_target=observed.target.clone();rt.last_cloud=model::now();rt.cloud_error.clear();
    if let Some(p)=rt.pending.clone(){
        if observed.target==p.to{
            rt.pending=None;rt.last_switch=model::now();rt.status=if cfg.enabled{"ddns_synced"}else{"paused"}.into();
            events.push(Event::new(site,"ddns_confirmed","云端已确认 DDNS 更新").transition(&p.from,&p.to,&p.request_id));
        }else if model::now().saturating_sub(p.since)>=cfg.confirm_seconds as i64{
            rt.pending=None;rt.status="ddns_error".into();
            events.push(Event::new(site,"ddns_timeout","确认期限内未观察到新的 DNS 记录值").transition(&p.from,&p.to,&p.request_id));
        }else{rt.status="ddns_pending".into();}
        return db.commit(site,rt,&[],&events).await;
    }
    let target=desired.ok_or_else(||anyhow!("DDNS 目标地址缺失"))?;
    if target==observed.target{rt.status="ddns_synced".into();return db.commit(site,rt,&[],&events).await;}
    if model::now().saturating_sub(rt.last_attempt)<cfg.retry_seconds as i64{
        rt.status="ddns_waiting".into();return db.commit(site,rt,&[],&events).await;
    }
    rt.last_attempt=model::now();rt.pending=Some(Pending{from:observed.target.clone(),to:target.clone(),since:rt.last_attempt,request_id:String::new()});rt.status="ddns_pending".into();
    events.push(Event::new(site,"ddns_requested","已记录 DDNS 更新请求").transition(&observed.target,&target,""));
    db.commit(site,rt,&[],&events).await?;events.clear();
    let result={let _permit=app.cloud_permits.acquire().await?;crate::providers::write(&app.cloud_client,cfg,&creds,&target,&observed).await};
    match result{
        Ok(id)=>{if let Some(p)=rt.pending.as_mut(){p.request_id=id;}}
        Err(e)=>{let message=e.to_string();events.push(Event::new(site,"ddns_error",format!("{message}；将先读取云端记录确认结果")).transition(&observed.target,&target,""));rt.cloud_error=message;}
    }
    db.commit(site,rt,&[],&events).await
}

#[cfg(test)]
mod tests{
    use super::*;
    fn extract(settings:&Settings,text:&str)->Result<IpAddr>{
        let mut addresses=BTreeSet::new();settings.extract(text,compile(&settings.pattern)?.as_ref(),&mut addresses);unique(addresses)
    }
    #[test]fn plain_and_regex_ipv4_ipv6(){
        let mut s=Settings::default();
        assert_eq!(extract(&s,"8.8.8.8\n").unwrap().to_string(),"8.8.8.8");
        assert!(extract(&s,"2606:4700::1111").is_err());
        s.pattern=r#""address"\s*:\s*"(?P<ip>[^"]+)""#.into();
        assert_eq!(extract(&s,r#"{"address":"8.8.4.4"}"#).unwrap().to_string(),"8.8.4.4");
        s.family=Family::Ipv6;
        assert_eq!(extract(&s,r#"{"address":"2606:4700:0:0::1111"}"#).unwrap().to_string(),"2606:4700::1111");
        assert!(extract(&s,r#"{"address":"::ffff:8.8.8.8"}"#).is_err());
    }
    #[test]fn ambiguous_private_and_invalid_addresses(){
        let mut s=Settings{pattern:r"([0-9.]+)".into(),..Default::default()};
        assert!(extract(&s,"8.8.8.8 1.1.1.1").is_err());
        assert_eq!(extract(&s,"8.8.8.8 8.8.8.8").unwrap().to_string(),"8.8.8.8");
        assert!(extract(&s,"192.168.1.1").is_err());
        s.allow_private=true;
        assert!(extract(&s,"192.168.1.1").is_ok());
        assert!(extract(&s,"127.0.0.1").is_err());
        assert!(extract(&s,"169.254.169.254").is_err());
        assert!(extract(&s,"999.1.2.3").is_err());
        s.pattern="(".into();assert!(s.validate().is_err());
    }
    #[test]fn validate_record_and_preset(){
        let mut c=crate::tests::config();c.mode=model::Mode::Ddns;c.provider=model::Provider::Route53;c.zone_id="Z123".into();c.record_id="AAAA".into();
        c.ddns=Some(Settings{family:Family::Ipv6,..Default::default()});
        let creds=model::Credentials{access_id:"key".into(),secret_key:"secret".into()};
        c.validate(&creds).unwrap();assert!(c.origins.is_empty());assert_eq!(c.dns_record_type(),Some("AAAA"));
        c.record_id="A".into();assert!(c.validate(&creds).is_err());
        assert_eq!(preset_url("ipify",Family::Ipv6),Some("https://api6.ipify.org"));
        assert_eq!(preset_url("ipify_json",Family::Ipv6),Some("https://api6.ipify.org?format=json"));
        let mut addresses=BTreeSet::new();c.ddns.as_ref().unwrap().extract(r#"{"ip":"2606:4700::1111"}"#,compile(preset_pattern("ipify_json")).unwrap().as_ref(),&mut addresses);
        assert_eq!(unique(addresses).unwrap().to_string(),"2606:4700::1111");
        assert!(website_url("file:///tmp/ip").is_err());assert!(website_url("https://user:pass@example.com").is_err());
    }
}
