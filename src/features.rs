//! Deployment-wide feature switches, read once at startup.
use crate::{ApiError, model::{Config,Mode,OriginMode}};
use anyhow::{ensure,Result};
use axum::{extract::Request,http::StatusCode,middleware::Next,response::{IntoResponse,Response}};
use std::{collections::{BTreeMap,HashSet},sync::OnceLock};

const NAMES:&[&str]=&["monitor","simulation","automatic","ddns","public_monitor","origin_groups","manual_checks","cloud_verify","discovery","reports","notifications","accounts","registration"];
static DISABLED:OnceLock<HashSet<String>>=OnceLock::new();

fn parse(value:&str)->Result<HashSet<String>>{
    let disabled:HashSet<_>=value.split(',').map(str::trim).filter(|s|!s.is_empty()).map(str::to_owned).collect();
    for name in &disabled{ensure!(NAMES.contains(&name.as_str()),"未知功能开关：{name}");}
    Ok(disabled)
}
pub fn init()->Result<()>{
    let value=match std::env::var("ORIGINPILOT_DISABLE_FEATURES"){
        Ok(v)=>v,Err(std::env::VarError::NotPresent)=>String::new(),Err(e)=>return Err(e.into())
    };
    let _=DISABLED.set(parse(&value)?);
    Ok(())
}
pub fn enabled(name:&str)->bool{
    !DISABLED.get().is_some_and(|d|d.contains(name))
}
pub fn snapshot()->BTreeMap<&'static str,bool>{
    NAMES.iter().map(|&n|(n,enabled(n)&&(n!="registration"||enabled("accounts")))).collect()
}
fn mode_name(mode:Mode)->&'static str{
    match mode{Mode::Monitor=>"monitor",Mode::Simulation=>"simulation",Mode::Automatic=>"automatic",Mode::Ddns=>"ddns"}
}
pub fn allows(mode:Mode,origin_mode:OriginMode)->bool{
    enabled(mode_name(mode))&&(origin_mode==OriginMode::Direct||enabled("origin_groups"))
}
pub fn require_config(cfg:&Config)->Result<()>{
    ensure!(allows(cfg.mode,cfg.origin_mode),"此运行模式或源站组功能已禁用");
    Ok(())
}
fn route_feature(path:&str)->Option<&'static str>{
    if path=="/api/discover"{Some("discovery")}
    else if path=="/api/notifications"||path.starts_with("/api/notifications/"){Some("notifications")}
    else if path=="/api/accounts"||path.starts_with("/api/accounts/"){Some("accounts")}
    else if matches!(path,"/api/register"|"/api/registration"){Some("registration")}
    else if path.starts_with("/api/sites/"){
        match path.rsplit('/').next(){Some("report")=>Some("reports"),Some("probe")=>Some("manual_checks"),Some("verify")=>Some("cloud_verify"),_=>None}
    }else{None}
}
pub async fn middleware(req:Request,next:Next)->Response{
    if let Some(feature)=route_feature(req.uri().path()){
        if !enabled(feature)||(feature=="registration"&&!enabled("accounts")){
            return ApiError(StatusCode::FORBIDDEN,"此功能已禁用".into()).into_response();
        }
    }
    next.run(req).await
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn feature_names_and_routes(){
        assert_eq!(parse(" ddns,notifications,ddns ").unwrap().len(),2);
        assert!(parse("typo").is_err());
        assert_eq!(route_feature("/api/sites/id/report"),Some("reports"));
        assert_eq!(route_feature("/api/sites/id/probe"),Some("manual_checks"));
        assert_eq!(route_feature("/api/accounts/user/password"),Some("accounts"));
        assert_eq!(route_feature("/api/password"),None);
        assert_eq!(route_feature("/api/sites/id/enable"),None);
    }
}
