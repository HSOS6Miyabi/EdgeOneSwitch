use crate::{db::Db, model::*, providers, App};
use anyhow::{anyhow, Result};
use futures_util::future::join_all;
use reqwest::{Client, redirect::Policy};
use std::{collections::{HashMap,HashSet}, net::{IpAddr,SocketAddr}, sync::Arc, time::{Duration,Instant}};
use tokio::{sync::{Mutex,Semaphore}, task::JoinSet};
use url::Url;

pub fn client_builder() -> reqwest::ClientBuilder {
    Client::builder().redirect(Policy::none()).no_proxy().connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15)).pool_idle_timeout(Duration::from_secs(60)).pool_max_idle_per_host(2).user_agent(concat!("OriginPilot/",env!("CARGO_PKG_VERSION")))
}
#[derive(Clone)]
pub struct Prober {
    base: Client,
    pinned: Arc<Mutex<HashMap<String,Client>>>,
    permits: Arc<Semaphore>,
}
impl Prober {
    pub fn new() -> Result<Self> { Ok(Self {base:client_builder().build()?,pinned:Arc::new(Mutex::new(HashMap::new())),permits:Arc::new(Semaphore::new(64))}) }
    async fn client(&self, o: &Origin) -> Result<Client> {
        let url = Url::parse(&o.health_url)?;
        let host = url_host(&url)?;
        let target = o.connection_target(&url)?;
        let port = url.port_or_known_default().ok_or_else(||anyhow!("无效端口"))?;
        // Re-resolve origin domains on every check; reuse the client while the address set is unchanged.
        let mut addresses = match target.parse::<IpAddr>() {
            Ok(ip) => vec![SocketAddr::new(ip, port)],
            Err(_) => tokio::net::lookup_host((target.as_str(), port)).await
                .map_err(|_| anyhow!("源站 DNS 解析失败"))?.collect::<Vec<_>>(),
        };
        addresses.sort_unstable();
        addresses.dedup();
        anyhow::ensure!(!addresses.is_empty(), "源站 DNS 未返回地址");
        anyhow::ensure!(addresses.iter().all(|a| allowed_probe_ip(a.ip())), "解析结果包含禁止访问的地址");
        if host.parse::<IpAddr>().is_ok() { return Ok(self.base.clone()); }
        let key = format!("{host}:{addresses:?}");
        let mut cache = self.pinned.lock().await;
        if let Some(c) = cache.get(&key) { return Ok(c.clone()); }
        let c = client_builder().resolve_to_addrs(&host, &addresses).build()?;
        if cache.len() >= 256 { cache.clear(); }
        cache.insert(key,c.clone());
        Ok(c)
    }
    pub async fn check_candidates(&self,cfg:&Config)->Vec<(Origin,Sample)>{
        let checks:Vec<_>=cfg.origins.iter().flat_map(|o|if cfg.origin_mode==OriginMode::GroupSwitch{o.members.clone()}else{vec![o.clone()]}).collect();
        let results=join_all(checks.iter().map(|o|self.check(o,cfg.timeout))).await;
        let mut rows:Vec<_>=checks.into_iter().zip(results).collect();
        if cfg.origin_mode==OriginMode::GroupSwitch {
            let by_id:HashMap<_,_>=rows.iter().map(|(o,s)|(o.id.clone(),s.clone())).collect();
            for group in &cfg.origins {
                let members:Vec<_>=group.members.iter().filter_map(|o|by_id.get(&o.id).cloned()).collect();
                rows.push((group.clone(),aggregate_group(&members,group.min_healthy)));
            }
        }
        rows
    }
    pub async fn check_site(&self,cfg:&Config)->Vec<(Origin,Sample)>{
        let public_check=async {
            if cfg.public_url.is_empty(){return None;}
            let public=Origin{id:"@public".into(),name:"公网网站".into(),target:if cfg.public_target.is_empty(){cfg.domain.clone()}else{cfg.public_target.clone()},health_url:cfg.public_url.clone(),members:vec![],min_healthy:1,connect_mode:if cfg.public_target.is_empty(){ConnectionMode::Independent}else{ConnectionMode::Direct},connect_ip:String::new(),host_header:String::new(),status_min:200,status_max:399,body_contains:String::new(),failure_conditions:vec![Condition{kind:ConditionKind::Unavailable,name:String::new(),value:String::new(),min:0,max:0,milliseconds:0}]};
            let sample=self.check(&public,cfg.timeout).await;
            Some((public,sample))
        };
        let (public,mut rows)=tokio::join!(public_check,self.check_candidates(cfg));
        if let Some(row)=public{rows.push(row);}
        rows
    }
    pub async fn check(&self, o: &Origin, timeout: u64) -> Sample {
        let _permit = match self.permits.acquire().await { Ok(p)=>p, Err(_)=>return Sample {ts:now(),detail:"监视服务正在停止".into(),..Default::default()} };
        let started = Instant::now();
        let mut sample = match self.check_inner(o,timeout,started).await {
            Ok(s)=>s,
            Err(e)=>evaluate(o,0,None,&[],false,false,true,started.elapsed().as_millis() as i64,e.to_string()),
        };
        sample.ts=now(); sample
    }
    async fn check_inner(&self,o:&Origin,timeout:u64,started:Instant)->Result<Sample> {
        let budget = Duration::from_secs(timeout);
        let client = tokio::time::timeout(budget, self.client(o)).await
            .map_err(|_| anyhow!("源站 DNS 解析或客户端初始化超时"))??;
        let remaining = budget.checked_sub(started.elapsed()).ok_or_else(||anyhow!("健康检查超时"))?;
        let mut req = client.get(&o.health_url).timeout(remaining).header("cache-control","no-cache, no-store").header("pragma","no-cache");
        if !o.host_header.is_empty() {req=req.header("host",o.host_header.as_str());}
        let mut response = req.send().await.map_err(|e|anyhow!(if e.is_timeout(){"HTTP 请求超时"}else if e.is_connect(){"连接失败（DNS、TCP 或 TLS）"}else{"HTTP 请求失败"}))?;
        let code = response.status().as_u16();
        let peer = response.remote_addr().map(|a|a.to_string()).unwrap_or_default();
        let headers=response.headers().clone();
        let need_body=!o.body_contains.is_empty() || o.failure_conditions.iter().any(|c|matches!(c.kind,ConditionKind::BodyContains|ConditionKind::BodyNotContains));
        const BODY_LIMIT:usize=64*1024;
        let mut bytes=Vec::new(); let mut complete=false; let mut error=false;
        if need_body || response.content_length().is_some_and(|n|n<=BODY_LIMIT as u64) {
            loop {
                match response.chunk().await {
                    Ok(Some(chunk))=>{
                        let len=chunk.len().min(BODY_LIMIT-bytes.len());
                        bytes.extend_from_slice(&chunk[..len]);
                        if len<chunk.len(){break;}
                    },
                    Ok(None)=>{complete=true;break}, Err(_)=>{error=true;break}
                }
            }
        }
        let detail=if error {format!("HTTP {code}；响应读取失败") } else {format!("HTTP {code}")};
        let detail=if peer.is_empty(){detail}else{format!("{detail} · {peer}")};
        Ok(evaluate(o,code,Some(&headers),&bytes,need_body,complete,error,started.elapsed().as_millis() as i64,detail))
    }
}

pub fn aggregate_group(members:&[Sample],minimum:usize)->Sample{
    let good=members.iter().filter(|s|s.ok).count();
    let failed=members.iter().filter(|s|!s.ok&&s.eligible).count();
    let suppressed=members.len().saturating_sub(good+failed);
    let ok=minimum>0&&good>=minimum;
    // A protected member may account for the shortfall; do not trigger failover in that case.
    let eligible=!ok&&minimum>0&&!members.is_empty()&&good+suppressed<minimum;
    Sample{ts:now(),ok,eligible,latency:members.iter().map(|s|s.latency).max().unwrap_or_default(),status_code:0,detail:format!("健康成员 {good}/{}；最低健康数 {minimum}；条件满足的故障 {failed}；条件未满足 {suppressed}",members.len()),conditions:vec![good+suppressed<minimum]}
}
pub fn evaluate(o:&Origin,code:u16,headers:Option<&reqwest::header::HeaderMap>,body:&[u8],body_read:bool,complete:bool,transport_error:bool,latency:i64,detail:String)->Sample {
    use ConditionKind::*;
    let contains=|needle:&str| !needle.is_empty() && body.windows(needle.len()).any(|w| w==needle.as_bytes());
    let ok=!transport_error && (o.status_min..=o.status_max).contains(&code) && (o.body_contains.is_empty() || contains(&o.body_contains));
    let conditions:Vec<bool>=o.failure_conditions.iter().map(|c| match c.kind {
        Unavailable=>!ok,
        TransportError=>transport_error,
        HttpStatus=>headers.is_some() && (c.min..=c.max).contains(&code),
        HttpStatusOrTransport=>transport_error || (headers.is_some() && (c.min..=c.max).contains(&code)),
        HeaderPresent=>headers.is_some_and(|h|h.contains_key(c.name.as_str())),
        HeaderAbsent=>headers.is_some_and(|h|!h.contains_key(c.name.as_str())),
        HeaderAbsentOrNoResponse=>headers.is_none_or(|h|!h.contains_key(c.name.as_str())),
        HeaderEquals=>headers.is_some_and(|h|h.get_all(c.name.as_str()).iter().any(|v|v.as_bytes()==c.value.as_bytes())),
        HeaderNotEquals=>headers.is_some_and(|h|!h.get_all(c.name.as_str()).iter().any(|v|v.as_bytes()==c.value.as_bytes())),
        HeaderNotEqualsOrNoResponse=>headers.is_none_or(|h|!h.get_all(c.name.as_str()).iter().any(|v|v.as_bytes()==c.value.as_bytes())),
        BodyContains=>body_read && contains(&c.value),
        BodyNotContains=>body_read && complete && !contains(&c.value),
        LatencyAtLeast=>latency>=c.milliseconds as i64,
    }).collect();
    let eligible=!ok && !conditions.is_empty() && conditions.iter().all(|v|*v);
    let detail=if ok {detail} else if eligible {format!("{detail}；所有切换条件均满足")} else {format!("{detail}；切换条件未全部满足")};
    Sample {ts:now(),ok,eligible,latency,status_code:code.into(),detail,conditions}

}

pub async fn verify(app: &App, cfg: &Config, creds: &Credentials) -> Result<providers::Observed> {
    let _permit = app.cloud_permits.acquire().await?;
    providers::read(&app.cloud_client,cfg,creds).await
}
fn apply_observation(site: &str,cfg:&Config,rt:&mut Runtime,obs:&providers::Observed,events:&mut Vec<Event>) {
    let old = rt.active.clone(); let active = cfg.by_target(&obs.target).map(|o|o.id.clone());
    rt.active=active.clone();rt.observed_target=obs.target.clone();rt.last_cloud=now();rt.cloud_error.clear();
    if let Some(pending)=rt.pending.clone() {
        if active.as_deref()==Some(pending.to.as_str()) {
            rt.last_switch=now();rt.pending=None;
            events.push(Event::new(site,"switch_confirmed","云端已确认源站变更；公网状态另行监视").transition(&pending.from,&pending.to,&pending.request_id));
        } else if now().saturating_sub(pending.since)>=cfg.confirm_seconds as i64 {
            rt.pending=None;
            events.push(Event::new(site,"switch_timeout","确认期限内未观察到目标源站，后续重新读取云端配置再决定是否切换").transition(&pending.from,&pending.to,&pending.request_id));
        }
    } else if old!=active {
        // External changes are observed, never silently overwritten without a fresh health decision.
        rt.last_switch=now();
        events.push(Event::new(site,"cloud_observed",format!("读取云端源站：{}",obs.target)).transition(old.as_deref().unwrap_or(""),active.as_deref().unwrap_or(""),&obs.request_id));
    }
}
fn cloud_error_key(message:&str)->&str{
    // Request IDs change on each failed call; compare the diagnostic part.
    message.split("RequestId:").next().unwrap_or(message).trim()
}
fn record_cloud_failure(site:&str,cfg:&Config,rt:&mut Runtime,events:&mut Vec<Event>,message:String,t:i64) {
    if cloud_error_key(&rt.cloud_error)!=cloud_error_key(&message) {events.push(Event::new(site,"cloud_error",message.clone()));}
    rt.cloud_error=message;
    if rt.pending.as_ref().is_some_and(|p|t.saturating_sub(p.since)>=cfg.confirm_seconds as i64) {
        if let Some(pending)=rt.pending.take(){
            events.push(Event::new(site,"switch_timeout","确认期限内无法读取云端配置；成功读取前暂停自动切换").transition(&pending.from,&pending.to,&pending.request_id));
        }
    }
}
async fn sync_cloud(app:&App,site:&str,cfg:&Config,rt:&mut Runtime,creds:&Credentials,events:&mut Vec<Event>)->Option<providers::Observed> {
    rt.last_cloud_attempt=now();
    match verify(app,cfg,creds).await {
        Ok(obs)=>{apply_observation(site,cfg,rt,&obs,events);Some(obs)},
        Err(e)=>{
            record_cloud_failure(site,cfg,rt,events,e.to_string(),now());None
        }
    }
}

const CONFIRM_POLL_SECONDS:i64=5;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum CycleKind { Health, Confirmation }

#[derive(Clone,Copy,Default)]
struct LaunchTimes { health:i64, cloud:i64 }

fn next_cycle(cfg:&Config,rt:&Runtime,t:i64,launched:LaunchTimes)->Option<CycleKind>{
    let health_due=cfg.enabled&&t.saturating_sub(rt.last_cycle.max(launched.health))>=cfg.interval as i64;
    let confirm_due=rt.pending.is_some()&&t.saturating_sub(rt.last_cloud_attempt.max(launched.cloud))>=CONFIRM_POLL_SECONDS;
    if health_due {Some(CycleKind::Health)}
    else if confirm_due {Some(CycleKind::Confirmation)}
    else {None}
}

async fn cycle(app:Arc<App>,db:Db,site_id:String,kind:CycleKind)->Result<()> {
    let lock=app.site_lock(&site_id).await;let _guard=lock.lock().await;
    let Some((site,secret))=db.get(&site_id).await? else{return Ok(())};
    let cfg=&site.config;let mut rt=site.runtime;let mut events=Vec::new();let mut samples=Vec::new();
    let check_health=cfg.enabled&&kind==CycleKind::Health;
    if !check_health&&rt.pending.is_none(){return Ok(())}
    let creds=if secret.is_empty(){Credentials::default()}else{app.vault.decode_credentials(&site_id,&secret)?};
    if check_health {
        let rows=app.prober.check_site(cfg).await;
        for (o,sample) in &rows {
            if o.id=="@public" {
                if rt.public.as_ref().is_some_and(|prev|prev.ok!=sample.ok)||(rt.public.is_none()&&!sample.ok){events.push(Event::new(&site_id,if sample.ok{"public_up"}else{"public_down"},format!("公网网站：{}",sample.detail)));}
                rt.public=Some(sample.clone());
            }else{
                let health=rt.health.entry(o.id.clone()).or_default();
                if health.observe(sample.clone(),cfg){let kind=if health.status==HealthStatus::Unhealthy{"origin_down"}else if health.status==HealthStatus::Healthy{"origin_up"}else if health.status==HealthStatus::Suppressed{"origin_suppressed"}else{"origin_unknown"};events.push(Event::new(&site_id,kind,format!("{}：{}",o.name,match health.status{HealthStatus::Healthy=>"健康",HealthStatus::Unhealthy=>"故障",HealthStatus::Unknown=>"等待检查",HealthStatus::Suppressed=>"切换条件未满足"})).transition(&o.id,"",""));}
            }
            samples.push((o.id.clone(),sample.clone()));
        }
        rt.last_cycle=now();
    }
    let t=now();let mut observed=None;
    if cfg.mode==Mode::Automatic || rt.pending.is_some(){
        let refresh=if rt.pending.is_some(){CONFIRM_POLL_SECONDS}else{30};
        if rt.last_cloud_attempt==0 || t.saturating_sub(rt.last_cloud_attempt)>=refresh {observed=sync_cloud(&app,&site_id,cfg,&mut rt,&creds,&mut events).await;}
    }else if cfg.mode==Mode::Simulation && rt.active.is_none(){rt.active=cfg.origins.first().map(|o|o.id.clone());rt.observed_target=cfg.origins.first().map(|o|o.target.clone()).unwrap_or_default();}
    else if cfg.mode==Mode::Monitor{rt.active=None;rt.observed_target.clear();}
    let old_status=rt.status.clone();
    if !cfg.enabled {rt.status="paused".into();}
    else if cfg.mode==Mode::Monitor {rt.status="monitoring".into();}
    else if rt.pending.is_some(){rt.status="switching".into();}
    else if cfg.mode==Mode::Automatic && !rt.cloud_error.is_empty(){rt.status="cloud_error".into();}
    else if rt.active.is_none(){rt.status=if cfg.mode==Mode::Automatic && rt.last_cloud>0{"unmanaged"}else{"waiting"}.into();}
    else {
        let decision=decide(cfg,&rt,now());
        rt.status=match &decision {Decision::NoHealthy=>"no_healthy",Decision::Wait=>"waiting",_=>if rt.active.as_deref()==cfg.origins.first().map(|o|o.id.as_str()){"primary"}else{"fallback"}}.into();
        if rt.status=="no_healthy" && old_status!="no_healthy"{events.push(Event::new(&site_id,"all_down","当前源站故障，暂无已确认健康的备用源站；保持现有云端配置"));}
        if let (true,Decision::Switch(to))=(check_health,decision) {
            let can_retry=now().saturating_sub(rt.last_attempt)>=cfg.retry_seconds as i64;
            if cfg.mode==Mode::Simulation {
                let from=rt.active.clone().unwrap_or_default();rt.active=Some(to.clone());rt.observed_target=cfg.origin(&to).map(|o|o.target.clone()).unwrap_or_default();rt.last_switch=now();rt.status=if cfg.origins[0].id==to{"primary"}else{"fallback"}.into();
                events.push(Event::new(&site_id,"switch_simulated","模拟切换完成，未调用云 API").transition(&from,&to,""));
            }else if cfg.mode==Mode::Automatic && can_retry {
                // Re-read immediately before changing cloud configuration. A pending request is persisted before sending.
                if observed.is_none(){observed=sync_cloud(&app,&site_id,cfg,&mut rt,&creds,&mut events).await;}
                if let Some(obs)=observed.as_ref(){
                    if let Decision::Switch(fresh_to)=decide(cfg,&rt,now()){
                        let from=rt.active.clone().unwrap_or_default();
                        let target=cfg.origin(&fresh_to).ok_or_else(||anyhow!("目标源站不存在"))?.target.clone();
                        rt.last_attempt=now();rt.pending=Some(Pending{from:from.clone(),to:fresh_to.clone(),since:now(),request_id:String::new()});rt.status="switching".into();
                        events.push(Event::new(&site_id,"switch_requested","已记录切换请求，即将修改云端源站").transition(&from,&fresh_to,""));
                        db.commit(&site_id,&rt,&samples,&events).await?;samples.clear();events.clear();
                        let result={let _permit=app.cloud_permits.acquire().await?;providers::write(&app.cloud_client,cfg,&creds,&target,obs).await};
                        match result {
                            Ok(request_id)=>{if let Some(p)=rt.pending.as_mut(){p.request_id=request_id.clone();}events.push(Event::new(&site_id,"switch_accepted","云 API 已受理，等待读取云端配置确认").transition(&from,&fresh_to,&request_id));},
                            Err(e)=>{events.push(Event::new(&site_id,"switch_error",format!("{}；将先查询云端配置，避免重复提交",e)).transition(&from,&fresh_to,""));}
                        }
                    }
                }else{rt.status="cloud_error".into();}
            }
        }
    }
    db.commit(&site_id,&rt,&samples,&events).await?;Ok(())
}

pub async fn run(app:Arc<App>) {
    let mut ticks=tokio::time::interval(Duration::from_secs(1));ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut jobs=JoinSet::new();let mut inflight=HashSet::<String>::new();let mut launched=HashMap::<String,LaunchTimes>::new();let mut last_prune=0;
    loop {
        ticks.tick().await;
        while let Some(result)=jobs.try_join_next(){match result{Ok((id,Ok(())))=>{inflight.remove(&id);},Ok((id,Err(e)))=>{inflight.remove(&id);tracing::warn!(site=%id,error=%e,"monitor cycle failed");},Err(e)=>{tracing::error!(error=%e,"monitor task stopped unexpectedly");inflight.clear();jobs.abort_all();}}}
        let Some(db)=app.db.read().await.clone() else{continue};
        if now()-last_prune>=3600 {last_prune=now();let db=db.clone();tokio::spawn(async move{if let Err(e)=db.prune().await{tracing::warn!(error=%e,"history cleanup failed");}});}
        let sites=match db.list().await{Ok(v)=>v,Err(e)=>{tracing::warn!(error=%e,"cannot read sites");continue;}};
        let ids:HashSet<_>=sites.iter().map(|s|s.id.clone()).collect();launched.retain(|id,_|ids.contains(id));
        // Prioritize overdue sites to prevent starvation when the concurrency limit is reached.
        let t=now();
        let mut sites:Vec<_>=sites.into_iter().filter_map(|s|{
            if inflight.contains(&s.id){return None;}
            let last=launched.get(&s.id).copied().unwrap_or_default();
            let kind=next_cycle(&s.config,&s.runtime,t,last)?;
            let due=match kind{
                CycleKind::Health=>s.runtime.last_cycle.max(last.health).saturating_add(s.config.interval as i64),
                CycleKind::Confirmation=>s.runtime.last_cloud_attempt.max(last.cloud).saturating_add(CONFIRM_POLL_SECONDS),
            };
            Some((due,kind,s))
        }).collect();
        sites.sort_by_key(|(due,_,_)|*due);
        for (_,kind,s) in sites {
            if inflight.len()>=16{break}
            let id=s.id;inflight.insert(id.clone());
            let last=launched.entry(id.clone()).or_default();
            if kind==CycleKind::Health{last.health=t;}
            last.cloud=t;
            let app=app.clone();let db=db.clone();
            jobs.spawn(async move{let result=cycle(app,db,id.clone(),kind).await;(id,result)});
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn public_and_origin_checks_run_concurrently(){
        let barrier=std::sync::Arc::new(tokio::sync::Barrier::new(2));
        let router=axum::Router::new().route("/",axum::routing::get({
            let barrier=barrier.clone();
            move||{let barrier=barrier.clone();async move{barrier.wait().await;"ok"}}
        }));
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr=listener.local_addr().unwrap();
        let task=tokio::spawn(async move{axum::serve(listener,router).await.unwrap()});
        let mut cfg=crate::tests::config();
        cfg.origins.truncate(1);
        cfg.origins[0].target=addr.ip().to_string();
        cfg.origins[0].health_url=format!("http://{addr}/");
        cfg.public_url=format!("http://{addr}/");
        let rows=Prober::new().unwrap().check_site(&cfg).await;
        assert_eq!(rows.len(),2);
        assert_eq!(rows[1].0.id,"@public");
        assert!(rows.iter().all(|(_,sample)|sample.ok));
        task.abort();
    }
    #[tokio::test]
    async fn body_limit_distinguishes_complete_and_truncated_responses(){
        let router=axum::Router::new()
            .route("/complete",axum::routing::get(||async{(axum::http::StatusCode::SERVICE_UNAVAILABLE,"a".repeat(64*1024))}))
            .route("/truncated",axum::routing::get(||async{(axum::http::StatusCode::SERVICE_UNAVAILABLE,"a".repeat(64*1024+1))}));
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr=listener.local_addr().unwrap();
        let task=tokio::spawn(async move{axum::serve(listener,router).await.unwrap()});
        let mut o=crate::tests::config().origins[0].clone();
        o.target=addr.ip().to_string();
        o.health_url=format!("http://{addr}/complete");
        o.failure_conditions=vec![Condition{kind:ConditionKind::BodyNotContains,name:String::new(),value:"not-present".into(),min:0,max:0,milliseconds:0}];
        let p=Prober::new().unwrap();
        let complete=p.check(&o,5).await;
        assert!(!complete.ok&&complete.eligible);
        o.health_url=format!("http://{addr}/truncated");
        let truncated=p.check(&o,5).await;
        assert!(!truncated.ok&&!truncated.eligible);
        task.abort();
    }
    #[test]
    fn unreadable_cloud_configuration_expires_pending_confirmation(){
        let cfg=crate::tests::config();
        let mut rt=Runtime{pending:Some(Pending{from:"primary".into(),to:"backup".into(),since:100,request_id:"request".into()}),..Default::default()};
        let mut events=Vec::new();
        let deadline=100+cfg.confirm_seconds as i64;
        record_cloud_failure("site",&cfg,&mut rt,&mut events,"API unavailable".into(),deadline-1);
        assert!(rt.pending.is_some());
        assert_eq!(events.len(),1);
        record_cloud_failure("site",&cfg,&mut rt,&mut events,"API unavailable".into(),deadline);
        assert!(rt.pending.is_none());
        assert_eq!(rt.cloud_error,"API unavailable");
        assert_eq!(events.len(),2);
        assert_eq!(events[1].kind,"switch_timeout");
        assert_eq!(events[1].request_id,"request");
        record_cloud_failure("site",&cfg,&mut rt,&mut events,"API unavailable".into(),deadline+1);
        assert_eq!(events.len(),2);
    }
    #[test]
    fn confirmation_schedule_is_independent_of_health_interval(){
        let mut cfg=crate::tests::config();cfg.interval=3600;
        let mut rt=Runtime{last_cycle:100,last_cloud_attempt:100,pending:Some(Pending{from:"primary".into(),to:"backup".into(),since:100,request_id:String::new()}),..Default::default()};
        let last=LaunchTimes{health:100,cloud:100};
        assert_eq!(next_cycle(&cfg,&rt,104,last),None);
        assert_eq!(next_cycle(&cfg,&rt,105,last),Some(CycleKind::Confirmation));
        let last=LaunchTimes{health:100,cloud:105};
        assert_eq!(next_cycle(&cfg,&rt,106,last),None);
        cfg.enabled=false;
        assert_eq!(next_cycle(&cfg,&rt,110,last),Some(CycleKind::Confirmation));
        cfg.enabled=true;
        let last=LaunchTimes{health:100,cloud:3699};
        assert_eq!(next_cycle(&cfg,&rt,3699,last),None);
        assert_eq!(next_cycle(&cfg,&rt,3700,last),Some(CycleKind::Health));
        rt.pending=None;
        assert_eq!(next_cycle(&cfg,&rt,110,LaunchTimes::default()),None);
        cfg.enabled=false;
        assert_eq!(next_cycle(&cfg,&rt,3700,LaunchTimes::default()),None);
    }
    #[test]fn request_ids_do_not_create_duplicate_cloud_alerts(){
        assert_eq!(cloud_error_key("腾讯云 API 错误：Unauthorized（RequestId: first）"),cloud_error_key("腾讯云 API 错误：Unauthorized（RequestId: second）"));
        assert_ne!(cloud_error_key("腾讯云 API 错误：Unauthorized（RequestId: first）"),cloud_error_key("腾讯云 API 错误：LimitExceeded（RequestId: first）"));
    }
}
