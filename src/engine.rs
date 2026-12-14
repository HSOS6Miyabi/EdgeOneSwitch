use crate::{db::{Db,Schedule}, model::*, providers, App};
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
// Only globally routable unicast addresses are accepted for non-administrators.
pub fn public_probe_ip(ip:IpAddr)->bool {
    match ip {
        IpAddr::V4(v)=>{
            let [a,b,c,_]=v.octets();
            !(a==0||a==10||a==127||a>=224||(a==100&&(64..=127).contains(&b))||
                (a==169&&b==254)||(a==172&&(16..=31).contains(&b))||
                (a==192&&(b==168||(b==0&&(c==0||c==2))||(b==88&&c==99)))||
                (a==198&&(b==18||b==19||(b==51&&c==100)))||(a==203&&b==0&&c==113))
        },
        IpAddr::V6(v)=>{
            if let Some(mapped)=v.to_ipv4_mapped(){return public_probe_ip(IpAddr::V4(mapped))}
            let s=v.segments();
            (s[0]&0xe000)==0x2000&&!(s[0]==0x2001&&(s[1]<0x0200||s[1]==0x0db8))&&s[0]!=0x2002&&!(s[0]==0x3fff&&(s[1]&0xf000)==0)
        }
    }
}
#[derive(Clone)]
pub struct Prober {
    base: Client,
    pinned: Arc<Mutex<HashMap<String,Client>>>,
    permits: Arc<Semaphore>,
    public_only:bool,
}
pub struct ProbeTarget<'a> { pub id:&'a str, pub name:&'a str }
impl<'a> From<&'a Origin> for ProbeTarget<'a> {
    fn from(origin:&'a Origin)->Self { Self{id:&origin.id,name:&origin.name} }
}
impl Prober {
    pub fn new() -> Result<Self> { Ok(Self {base:client_builder().build()?,pinned:Arc::new(Mutex::new(HashMap::new())),permits:Arc::new(Semaphore::new(64)),public_only:false}) }
    pub fn for_owner(&self,owner:&str)->Self{
        let mut prober=self.clone();prober.public_only=owner!="admin";prober
    }
    async fn client(&self, o: &Origin) -> Result<Client> {
        let url = Url::parse(&o.health_url)?;
        let host = url_host(&url)?;
        let target = o.connection_target(&url)?;
        let port = url.port_or_known_default().ok_or_else(||anyhow!("无效端口"))?;
        anyhow::ensure!(!self.public_only||matches!(port,80|443),"普通用户仅可使用 HTTP/HTTPS 标准端口");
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
        anyhow::ensure!(!self.public_only||addresses.iter().all(|a|public_probe_ip(a.ip())),"普通用户仅可检查公网地址");
        if host.parse::<IpAddr>().is_ok() { return Ok(self.base.clone()); }
        let key = format!("{host}:{addresses:?}");
        let mut cache = self.pinned.lock().await;
        if let Some(c) = cache.get(&key) { return Ok(c.clone()); }
        let c = client_builder().resolve_to_addrs(&host, &addresses).build()?;
        if cache.len() >= 256 { cache.clear(); }
        cache.insert(key,c.clone());
        Ok(c)
    }
    pub async fn check_candidates<'a>(&self,cfg:&'a Config)->Vec<(ProbeTarget<'a>,Sample)>{
        let checks:Vec<_>=cfg.origins.iter().flat_map(|o|{
            if cfg.origin_mode.grouped(){o.members.as_slice()}else{std::slice::from_ref(o)}
        }).collect();
        let results=join_all(checks.iter().map(|o|self.check(o,cfg.timeout))).await;
        let mut groups=Vec::new();
        if cfg.origin_mode.grouped() {
            // join_all preserves member order, so each group occupies a contiguous slice.
            let mut start=0;
            for group in &cfg.origins {
                let end=start+group.members.len();
                groups.push((ProbeTarget::from(group),aggregate_group(&results[start..end],group.min_healthy)));
                start=end;
            }
        }
        checks.into_iter().map(ProbeTarget::from).zip(results).chain(groups).collect()
    }
    pub async fn check_site<'a>(&self,cfg:&'a Config)->Vec<(ProbeTarget<'a>,Sample)>{
        let public_check=async {
            if cfg.public_url.is_empty()||!crate::features::enabled("public_monitor"){return None;}
            let public=Origin{id:"@public".into(),name:"公网网站".into(),target:if cfg.public_target.is_empty(){cfg.domain.clone()}else{cfg.public_target.clone()},health_url:cfg.public_url.clone(),upstream_ports:Default::default(),members:vec![],min_healthy:1,priority:None,connect_mode:if cfg.public_target.is_empty(){ConnectionMode::Independent}else{ConnectionMode::Direct},connect_ip:String::new(),host_header:String::new(),status_min:200,status_max:399,body_contains:String::new(),failure_conditions:vec![Condition{kind:ConditionKind::Unavailable,name:String::new(),value:String::new(),min:0,max:0,milliseconds:0}]};
            let sample=self.check(&public,cfg.timeout).await;
            Some((ProbeTarget{id:"@public",name:"公网网站"},sample))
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
        let need_body=!o.body_contains.is_empty() || o.failure_conditions.iter().any(|c|matches!(c.kind,ConditionKind::BodyContains|ConditionKind::BodyNotContains));
        const BODY_LIMIT:usize=64*1024;
        let mut bytes=Vec::new(); let mut complete=false; let mut error=false;
        if need_body || response.content_length().is_none_or(|n|n<=BODY_LIMIT as u64) {
            let mut remaining=BODY_LIMIT;
            loop {
                match response.chunk().await {
                    Ok(Some(chunk))=>{
                        let len=chunk.len().min(remaining);
                        if need_body {bytes.extend_from_slice(&chunk[..len]);}
                        remaining-=len;
                        if len<chunk.len(){break;}
                    },
                    Ok(None)=>{complete=true;break}, Err(_)=>{error=true;break}
                }
            }
        }
        let detail=if error {format!("HTTP {code}；响应读取失败") } else {format!("HTTP {code}")};
        let detail=if peer.is_empty(){detail}else{format!("{detail} · {peer}")};
        Ok(evaluate(o,code,Some(response.headers()),&bytes,need_body,complete,error,started.elapsed().as_millis() as i64,detail))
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
struct LaunchTimes { health:i64, cloud:i64, updated_at:i64 }

fn next_cycle(site:&Schedule,t:i64,launched:LaunchTimes)->Option<(i64,CycleKind)>{
    let last=if launched.updated_at==site.updated_at {launched}else{LaunchTimes::default()};
    let health_due=site.last_cycle.max(last.health).saturating_add(site.interval as i64);
    let confirm_due=site.last_cloud_attempt.max(last.cloud).saturating_add(CONFIRM_POLL_SECONDS);
    if site.enabled && t>=health_due {Some((health_due,CycleKind::Health))}
    else if site.pending && t>=confirm_due {Some((confirm_due,CycleKind::Confirmation))}
    else {None}
}

fn assess(cfg:&Config,rt:&Runtime,t:i64)->(&'static str,Decision) {
    if !cfg.enabled {return ("paused",Decision::Wait);}
    if cfg.mode==Mode::Monitor {return ("monitoring",Decision::Wait);}
    if rt.pending.is_some() {return ("switching",Decision::Wait);}
    if cfg.mode==Mode::Automatic && !rt.cloud_error.is_empty() {return ("cloud_error",Decision::Wait);}
    let Some(active)=rt.active.as_deref() else {
        let status=if cfg.mode==Mode::Automatic && rt.last_cloud>0 {"unmanaged"}else{"waiting"};
        return (status,Decision::Wait);
    };
    let decision=decide(cfg,rt,t);
    let status=match decision {
        Decision::NoHealthy=>"no_healthy",
        Decision::Wait=>"waiting",
        _ if cfg.is_primary(active)=>"primary",
        _=>"fallback",
    };
    (status,decision)
}

async fn cycle(app:Arc<App>,db:Db,site_id:String,owner:String,kind:CycleKind)->Result<()> {
    let _features=crate::features::read_guard().await;
    let Ok(_account)=app.account_gate(&owner).await.try_read_owned() else{return Ok(())};
    if !crate::accounts::is_active(&app,&owner).await?{return Ok(())}
    let lock=app.site_lock(&site_id).await;let _guard=lock.lock().await;
    let Some((site,secret))=db.get(&site_id).await? else{return Ok(())};
    let cfg=&site.config;let mut rt=site.runtime;let mut events=Vec::new();let mut samples=Vec::new();
    let check_health=cfg.enabled&&kind==CycleKind::Health&&crate::features::allows(cfg.mode,cfg.origin_mode);
    if cfg.mode==Mode::Ddns{return crate::ddns::cycle(&app,&db,&site_id,cfg,&mut rt,&secret,check_health).await;}
    if !check_health&&rt.pending.is_none(){return Ok(())}
    let use_cloud=cfg.mode==Mode::Automatic || rt.pending.is_some();
    let creds=if use_cloud && !secret.is_empty(){app.vault.decode_credentials(&site_id,&secret)?}else{Credentials::default()};
    if check_health {
        let prober=app.prober.for_owner(&owner);let rows=prober.check_site(cfg).await;
        for (o,sample) in rows {
            if o.id=="@public" {
                if rt.public.as_ref().is_some_and(|prev|prev.ok!=sample.ok)||(rt.public.is_none()&&!sample.ok){events.push(Event::new(&site_id,if sample.ok{"public_up"}else{"public_down"},format!("公网网站：{}",sample.detail)));}
                rt.public=Some(sample.clone());
            }else{
                let health=rt.health.entry(o.id.to_owned()).or_default();
                if health.observe(sample.clone(),cfg){let kind=if health.status==HealthStatus::Unhealthy{"origin_down"}else if health.status==HealthStatus::Healthy{"origin_up"}else if health.status==HealthStatus::Suppressed{"origin_suppressed"}else{"origin_unknown"};events.push(Event::new(&site_id,kind,format!("{}：{}",o.name,match health.status{HealthStatus::Healthy=>"健康",HealthStatus::Unhealthy=>"故障",HealthStatus::Unknown=>"等待检查",HealthStatus::Suppressed=>"切换条件未满足"})).transition(o.id,"",""));}
            }
            samples.push((o.id.to_owned(),sample));
        }
        rt.last_cycle=now();
    }
    let t=now();let mut observed=None;
    if use_cloud {
        let refresh=if rt.pending.is_some(){CONFIRM_POLL_SECONDS}else{30};
        if rt.last_cloud_attempt==0 || t.saturating_sub(rt.last_cloud_attempt)>=refresh {observed=sync_cloud(&app,&site_id,cfg,&mut rt,&creds,&mut events).await;}
    }else if cfg.mode==Mode::Simulation && rt.active.is_none(){if let Some(o)=cfg.initial_origin(){rt.active=Some(o.id.clone());rt.observed_target=o.target.clone();}}
    else if cfg.mode==Mode::Monitor{rt.active=None;rt.observed_target.clear();}
    let mut assessment=assess(cfg,&rt,now());
    let can_write=check_health && cfg.mode==Mode::Automatic && now().saturating_sub(rt.last_attempt)>=cfg.retry_seconds as i64;
    if can_write && observed.is_none() && matches!(assessment.1,Decision::Switch(_)) {
        // A separate operator may have changed the active origin since the last cloud refresh.
        observed=sync_cloud(&app,&site_id,cfg,&mut rt,&creds,&mut events).await;
        assessment=assess(cfg,&rt,now());
    }
    let (status,decision)=assessment;
    if status=="no_healthy" && rt.status!=status {
        events.push(Event::new(&site_id,"all_down","当前源站故障，暂无已确认健康的备用源站；保持现有云端配置"));
    }
    rt.status=status.into();
    if let (true,Decision::Switch(to))=(check_health,decision) {
        let from=rt.active.clone().unwrap_or_default();
        let target=cfg.origin(&to).ok_or_else(||anyhow!("目标源站不存在"))?.target.clone();
        if cfg.mode==Mode::Simulation {
            rt.active=Some(to.clone());rt.observed_target=target;rt.last_switch=now();
            rt.status=if cfg.is_primary(&to){"primary"}else{"fallback"}.into();
            events.push(Event::new(&site_id,"switch_simulated","模拟切换完成，未调用云 API").transition(&from,&to,""));
        }else if let (true,Some(obs))=(can_write,observed.as_ref()) {
            rt.last_attempt=now();rt.pending=Some(Pending{from:from.clone(),to:to.clone(),since:now(),request_id:String::new()});rt.status="switching".into();
            events.push(Event::new(&site_id,"switch_requested","已记录切换请求，即将修改云端源站").transition(&from,&to,""));
            db.commit(&site_id,&rt,&samples,&events).await?;samples.clear();events.clear();
            let result={let _permit=app.cloud_permits.acquire().await?;providers::write(&app.cloud_client,cfg,&creds,&target,obs).await};
            match result {
                Ok(request_id)=>{if let Some(p)=rt.pending.as_mut(){p.request_id=request_id.clone();}events.push(Event::new(&site_id,"switch_accepted","云 API 已受理，等待读取云端配置确认").transition(&from,&to,&request_id));},
                Err(e)=>{events.push(Event::new(&site_id,"switch_error",format!("{}；将先查询云端配置，避免重复提交",e)).transition(&from,&to,""));}
            }
        }
    }
    db.commit(&site_id,&rt,&samples,&events).await?;Ok(())
}

#[derive(Default)]
struct Cycles {
    jobs:JoinSet<Result<()>>,
    inflight:HashMap<tokio::task::Id,String>,
    launched:HashMap<String,LaunchTimes>,
}
impl Cycles {
    fn finish(&mut self) {
        while let Some(result)=self.jobs.try_join_next_with_id() {
            let (task,result)=match result {
                Ok(pair)=>pair,
                Err(error)=>(error.id(),Err(error.into())),
            };
            let Some(id)=self.inflight.remove(&task) else {continue};
            match result {
                // A successful cycle persisted its timestamps. A later edit or resume can reset them.
                Ok(())=>{self.launched.remove(&id);}
                Err(error)=>tracing::warn!(site=%id,%error,"monitor cycle failed"),
            }
        }
    }
}

pub async fn run(app:Arc<App>) {
    let mut ticks=tokio::time::interval(Duration::from_secs(1));ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut cycles=Cycles::default();
    let mut last_prune:Option<std::time::Instant>=None;
    let mut maintenance=tokio::task::JoinSet::new();
    loop {
        ticks.tick().await;
        cycles.finish();
        if let Some(result)=maintenance.try_join_next() {
            match result {
                Ok(Ok(()))=>{},
                Ok(Err(e))=>tracing::warn!(error=%e,"database maintenance failed"),
                Err(e)=>tracing::warn!(error=%e,"database maintenance task failed"),
            }
        }
        let Some(db)=app.db.read().await.clone() else{continue};
        if maintenance.is_empty() && last_prune.map_or(true,|t|t.elapsed()>=Duration::from_secs(3600)) {
            last_prune=Some(std::time::Instant::now());
            let db=db.clone();
            maintenance.spawn(async move{db.prune().await});
        }
        if cycles.inflight.len()>=16 {continue;}
        let sites=match db.schedules().await{Ok(v)=>v,Err(e)=>{tracing::warn!(error=%e,"cannot read sites");continue;}};
        let active=if sites.iter().any(|s|s.owner!="admin"){
            match crate::accounts::active_users(&app).await{Ok(users)=>users,Err(e)=>{tracing::warn!(error=%e,"cannot read active accounts");HashSet::from(["admin".to_owned()])}}
        }else{HashSet::from(["admin".to_owned()])};
        let ids:HashSet<_>=sites.iter().map(|s|s.id.as_str()).collect();
        cycles.launched.retain(|id,_|ids.contains(id.as_str()));
        // Prioritize overdue sites to prevent starvation when the concurrency limit is reached.
        let t=now();
        let mut sites:Vec<_>=sites.into_iter().filter_map(|s|{
            if !active.contains(&s.owner)||cycles.inflight.values().any(|id|id==&s.id){return None;}
            let mut s=s;
            if !crate::features::allows(s.mode,s.origin_mode){s.enabled=false;}
            let last=cycles.launched.get(&s.id).copied().unwrap_or_default();
            let (due,kind)=next_cycle(&s,t,last)?;
            Some((due,kind,s))
        }).collect();
        sites.sort_by_key(|(due,_,_)|*due);
        for (_,kind,s) in sites {
            if cycles.inflight.len()>=16{break}
            let last=cycles.launched.entry(s.id.clone()).or_default();
            if last.updated_at!=s.updated_at {*last=LaunchTimes{updated_at:s.updated_at,..Default::default()};}
            if kind==CycleKind::Health{last.health=t;}
            last.cloud=t;
            let job=cycles.jobs.spawn(cycle(app.clone(),db.clone(),s.id.clone(),s.owner.clone(),kind));
            cycles.inflight.insert(job.id(),s.id);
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
    async fn interrupted_chunked_response_fails_without_a_text_condition(){
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr=listener.local_addr().unwrap();
        let task=tokio::spawn(async move{
            use tokio::io::{AsyncReadExt,AsyncWriteExt};
            let (mut socket,_)=listener.accept().await.unwrap();
            let mut request=Vec::new();
            while !request.ends_with(b"\r\n\r\n") {request.push(socket.read_u8().await.unwrap());}
            socket.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n").await.unwrap();
            socket.shutdown().await.unwrap();
        });
        let mut o=crate::tests::config().origins.remove(0);
        o.target=addr.ip().to_string();
        o.health_url=format!("http://{addr}/");
        let sample=Prober::new().unwrap().check(&o,2).await;
        task.await.unwrap();
        assert_eq!(sample.status_code,200);
        assert!(!sample.ok&&sample.eligible);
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
    fn cloud_refresh_updates_selection_and_status_together(){
        let mut cfg=crate::tests::config();
        cfg.mode=Mode::Automatic;
        cfg.failure_count=1;
        cfg.recovery_count=1;
        let (primary,backup)=(&cfg.origins[0],&cfg.origins[1]);
        let mut rt=Runtime{active:Some(primary.id.clone()),..Default::default()};
        let t=now();
        rt.health.entry(primary.id.clone()).or_default().observe(Sample{ts:t,eligible:true,..Default::default()},&cfg);
        rt.health.entry(backup.id.clone()).or_default().observe(Sample{ts:t,ok:true,..Default::default()},&cfg);
        assert_eq!(assess(&cfg,&rt,t),("primary",Decision::Switch(backup.id.clone())));
        let mut obs=providers::Observed{target:backup.target.clone(),record_type:String::new(),request_id:String::new(),metadata:serde_json::Value::Null};
        let mut events=Vec::new();
        apply_observation("site",&cfg,&mut rt,&obs,&mut events);
        assert_eq!(assess(&cfg,&rt,t),("fallback",Decision::Stay));
        obs.target="other.example.org".into();
        apply_observation("site",&cfg,&mut rt,&obs,&mut events);
        assert_eq!(assess(&cfg,&rt,t),("unmanaged",Decision::Wait));
        record_cloud_failure("site",&cfg,&mut rt,&mut events,"API unavailable".into(),t);
        assert_eq!(assess(&cfg,&rt,t),("cloud_error",Decision::Wait));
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
    fn schedule()->Schedule {
        Schedule{id:"site".into(),owner:"admin".into(),mode:Mode::Automatic,origin_mode:OriginMode::Direct,interval:3600,enabled:true,last_cycle:100,last_cloud_attempt:100,pending:true,updated_at:95}
    }
    #[test]
    fn confirmation_schedule_is_independent_of_health_interval(){
        let mut site=schedule();
        let mut last=LaunchTimes{health:100,cloud:100,updated_at:site.updated_at};
        assert_eq!(next_cycle(&site,104,last),None);
        assert_eq!(next_cycle(&site,105,last),Some((105,CycleKind::Confirmation)));
        last.cloud=105;
        assert_eq!(next_cycle(&site,106,last),None);
        site.enabled=false;
        assert_eq!(next_cycle(&site,110,last),Some((110,CycleKind::Confirmation)));
        site.enabled=true;
        last.cloud=3699;
        assert_eq!(next_cycle(&site,3699,last),None);
        assert_eq!(next_cycle(&site,3700,last),Some((3700,CycleKind::Health)));
        site.pending=false;
        assert_eq!(next_cycle(&site,110,LaunchTimes::default()),None);
        site.enabled=false;
        assert_eq!(next_cycle(&site,3700,LaunchTimes::default()),None);
    }
    #[tokio::test]
    async fn successful_checks_follow_saved_schedule_and_failed_checks_back_off(){
        let mut cycles=Cycles::default();
        let mut site=schedule();
        site.pending=false;
        site.last_cycle=0;
        for success in [false,true] {
            let task=cycles.jobs.spawn(async move{anyhow::ensure!(success,"failed");Ok(())});
            cycles.inflight.insert(task.id(),site.id.clone());
            cycles.launched.insert(site.id.clone(),LaunchTimes{health:5000,cloud:5000,updated_at:site.updated_at});
            while !cycles.inflight.is_empty(){tokio::task::yield_now().await;cycles.finish();}
            let last=cycles.launched.get(&site.id).copied().unwrap_or_default();
            assert_eq!(next_cycle(&site,5001,last).is_some(),success);
            site.updated_at+=1;
            assert_eq!(next_cycle(&site,5001,last),Some((3600,CycleKind::Health)));
        }
    }
    #[test]fn request_ids_do_not_create_duplicate_cloud_alerts(){
        assert_eq!(cloud_error_key("腾讯云 API 错误：Unauthorized（RequestId: first）"),cloud_error_key("腾讯云 API 错误：Unauthorized（RequestId: second）"));
        assert_ne!(cloud_error_key("腾讯云 API 错误：Unauthorized（RequestId: first）"),cloud_error_key("腾讯云 API 错误：LimitExceeded（RequestId: first）"));
    }
}
