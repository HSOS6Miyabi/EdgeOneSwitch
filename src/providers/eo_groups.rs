use super::*;
use crate::model::{Origin,OriginMode,valid_group_id,valid_target};
use std::collections::HashSet;

pub(super) async fn list(client:&Client,c:&Credentials,zone:&str,ids:Option<&[String]>,offset:u64)->Result<Value>{
    let mut p=json!({"ZoneId":zone,"Offset":offset,"Limit":100});
    if let Some(ids)=ids{p["Filters"]=json!([{"Name":"origin-group-id","Values":ids,"Fuzzy":false}]);}
    tencent(client,c,"DescribeOriginGroup",p).await
}

fn records<'a>(group:&'a Value,expected:Option<&[Origin]>)->Result<&'a [Value]> {
    ensure!(matches!(group.get("Type").and_then(Value::as_str),Some("GENERAL"|"HTTP")),"不支持的 EO 源站组类型");
    let r=group.get("Records").and_then(Value::as_array).ok_or_else(||anyhow!("EO 源站组缺少成员列表"))?;
    ensure!(!r.is_empty()&&r.len()<=16,"每个源站组需要 1–16 个普通成员");
    let mut seen=HashSet::with_capacity(r.len());
    for x in r {
        let target=x.get("Record").and_then(Value::as_str).unwrap_or("");
        ensure!(valid_target(target)&&seen.insert(canonical_target(target)),"源站组成员无效或地址重复");
        ensure!(x.get("Type").and_then(Value::as_str)==Some("IP_DOMAIN")&&x.get("Private").and_then(Value::as_bool)!=Some(true)&&!nonempty(x.get("PrivateParameters")),"源站组含非普通 IP/域名成员");
        ensure!(x.get("Weight").is_none_or(|w|w.is_null()||w.as_u64().is_some_and(|n|n<=100)),"源站权重无效");
    }
    if let Some(members)=expected {
        ensure!(members.len()==seen.len()&&members.iter().all(|o|seen.remove(&o.target)),"EO 云端源站组成员已变化，请重新读取并核对健康检查配置");
    }
    Ok(r)
}
fn exclusive_reference(group:&Value,cfg:&Config)->Result<()>{
    let refs=group.get("References").and_then(Value::as_array).ok_or_else(||anyhow!("EO 未返回源站组引用信息，拒绝修改组权重"))?;
    ensure!(refs.len()==1&&refs[0]["InstanceType"]=="acceleration-domain"&&refs[0]["ZoneId"]==cfg.zone_id
        &&refs[0]["InstanceName"].as_str().is_some_and(|name|canonical_target(name)==cfg.domain),"组内权重模式要求源站组仅由本站加速域名直接引用");
    Ok(())
}
fn group_by_id<'a>(v:&'a Value,id:&str)->Result<&'a Value>{
    v.get("OriginGroups").and_then(Value::as_array).and_then(|a|a.iter().find(|g|g["GroupId"].as_str()==Some(id))).ok_or_else(||anyhow!("EO 未找到所选源站组"))
}
fn weighted_group<'a>(group:&'a Value,cfg:&Config)->Result<(&'a [Value],String)>{
    ensure!(group["GroupId"]==cfg.origin_group_id,"源站组读取状态不匹配");
    exclusive_reference(group,cfg)?;
    let members=records(group,Some(&cfg.origins))?;
    ensure!(group["Type"]!="HTTP"||group["HostHeader"].is_string(),"EO HTTP 源站组未返回 HostHeader，无法更新权重");
    let mut active=None;
    for r in members {
        let weight=r.get("Weight").and_then(Value::as_u64).ok_or_else(||anyhow!("组内权重模式要求所有成员显式配置权重"))?;
        if weight>0 {
            ensure!(active.is_none(),"组内权重模式只允许一个正权重成员");
            active=Some(canonical_target(r["Record"].as_str().unwrap()));
        }
    }
    Ok((members,active.ok_or_else(||anyhow!("组内权重模式需要一个正权重成员"))?))
}
fn validate_switch_group(group:&Value,candidate:&Origin)->Result<()>{
    let members=records(group,Some(&candidate.members))?;
    ensure!(members.iter().all(|r|r.get("Weight").and_then(Value::as_u64)!=Some(0)),"整组切换要求组内成员均可接收流量，请检查零权重成员");
    Ok(())
}
pub(super) async fn read(client:&Client,cfg:&Config,creds:&Credentials,origin:&Value,domain_response:&Value)->Result<Observed>{
    ensure!(origin["OriginType"]=="ORIGIN_GROUP"&&origin.get("BackupOrigin").and_then(Value::as_str).unwrap_or("").is_empty(),"EO 需要直接引用一个普通源站组，且未配置旧版备用源站");
    let id=origin.get("Origin").and_then(Value::as_str).filter(|s|valid_group_id(s)).ok_or_else(||anyhow!("仅支持同站点源站组，不支持跨站点引用"))?;
    match cfg.origin_mode {
        OriginMode::GroupMembers=>{
            ensure!(id==cfg.origin_group_id,"EO 当前引用的源站组与配置不符");
            let v=list(client,creds,&cfg.zone_id,Some(&[id.to_owned()]),0).await?;
            let group=group_by_id(&v,id)?;
            let (_,active)=weighted_group(group,cfg)?;
            Ok(Observed{target:active,record_type:"ORIGIN_GROUP_MEMBERS".into(),request_id:request_id(&v)?,metadata:group.clone()})
        }
        OriginMode::GroupSwitch=>{
            let ids:Vec<_>=cfg.origins.iter().map(|o|o.target.clone()).collect();
            let v=list(client,creds,&cfg.zone_id,Some(&ids),0).await?;
            for candidate in &cfg.origins{validate_switch_group(group_by_id(&v,&candidate.target)?,candidate)?;}
            Ok(Observed{target:id.into(),record_type:"ORIGIN_GROUP".into(),request_id:request_id(domain_response)?,metadata:origin.clone()})
        }
        OriginMode::Direct|OriginMode::LocalGroup=>bail!("无效源站模式")
    }
}
fn weight_payload(group:&Value,cfg:&Config,target:&str)->Result<Value>{
    let (members,_)=weighted_group(group,cfg)?;
    let target=cfg.by_target(target).ok_or_else(||anyhow!("目标成员不在列表内"))?;
    let mut out=Vec::with_capacity(members.len());
    for r in members {
        let raw=r["Record"].as_str().unwrap();
        let mut item=json!({"Record":raw,"Type":"IP_DOMAIN","Weight":if canonical_target(raw)==target.target{100}else{0}});
        if let Some(id)=r.get("RecordId").and_then(Value::as_str).filter(|s|!s.is_empty()){item["RecordId"]=json!(id);}
        out.push(item);
    }
    let mut p=json!({"ZoneId":cfg.zone_id,"GroupId":cfg.origin_group_id,"Type":group["Type"],"Records":out});
    if group["Type"]=="HTTP" {
        p["HostHeader"]=group["HostHeader"].clone();
    }
    Ok(p)
}
fn group_switch_payload(cfg:&Config,target:&str,observed:&Observed)->Result<Value>{
    ensure!(observed.record_type=="ORIGIN_GROUP"&&valid_group_id(target)&&cfg.by_target(target).is_some(),"无效的整组切换目标");
    // OriginInfo.HostHeader is accepted only for IP_DOMAIN by the EO API.
    Ok(json!({"ZoneId":cfg.zone_id,"DomainName":cfg.domain,"OriginInfo":{"OriginType":"ORIGIN_GROUP","Origin":target}}))
}
pub(super) async fn write(client:&Client,cfg:&Config,creds:&Credentials,target:&str,observed:&Observed)->Result<String>{
    match cfg.origin_mode {
        OriginMode::GroupMembers=>{
            ensure!(observed.record_type=="ORIGIN_GROUP_MEMBERS","源站组读取状态不匹配");
            let payload=weight_payload(&observed.metadata,cfg,target)?;
            let v=tencent(client,creds,"ModifyOriginGroup",payload).await?;
            request_id(&v)
        }
        OriginMode::GroupSwitch=>{
            ensure!(observed.record_type=="ORIGIN_GROUP"&&valid_group_id(target),"无效的整组切换目标");
            let v=tencent(client,creds,"ModifyAccelerationDomain",group_switch_payload(cfg,target,observed)?).await?;
            request_id(&v)
        }
        OriginMode::Direct|OriginMode::LocalGroup=>bail!("无效源站模式")
    }
}
pub(super) fn public_group(g:&Value)->Option<Value>{
    let id=g.get("GroupId")?.as_str()?;
    if !valid_group_id(id){return None;}
    let r=records(g,None).ok()?;
    Some(json!({"id":id,"name":g.get("Name").and_then(Value::as_str).unwrap_or(id),"kind":g["Type"],"host_header":g.get("HostHeader").and_then(Value::as_str).unwrap_or(""),"references":g.get("References").and_then(Value::as_array).map(|a|a.len()),"members":r.iter().map(|x|json!({"target":canonical_target(x["Record"].as_str().unwrap()),"weight":x.get("Weight")})).collect::<Vec<_>>()}))
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn group_switch_only_sends_supported_origin_fields(){
        let mut c=crate::tests::config();c.origin_mode=OriginMode::GroupSwitch;
        c.origins[0].target="origin-primary".into();c.origins[1].target="origin-backup".into();
        c.origin_host="legacy.example.net".into();
        let observed=Observed{target:"origin-primary".into(),record_type:"ORIGIN_GROUP".into(),request_id:"req".into(),metadata:json!({"OriginType":"ORIGIN_GROUP","Origin":"origin-primary","HostHeader":"old.example.net"})};
        let p=group_switch_payload(&c,"origin-backup",&observed).unwrap();
        assert_eq!(p["OriginInfo"],json!({"OriginType":"ORIGIN_GROUP","Origin":"origin-backup"}));
        assert!(group_switch_payload(&c,"origin-other",&observed).is_err());
    }
    #[test]
    fn weights_select_one_canonical_member_and_preserve_record_order(){
        let mut c=crate::tests::config();
        c.origin_mode=OriginMode::GroupMembers;c.origin_group_id="og-test".into();
        c.origins.truncate(2);
        c.origins[0].target="origin.example.net".into();
        let mut group=json!({
            "GroupId":c.origin_group_id,"Type":"HTTP","HostHeader":"backend.example.net",
            "References":[{"InstanceType":"acceleration-domain","InstanceName":"WWW.EXAMPLE.COM.","ZoneId":c.zone_id}],
            "Records":[
                {"Record":"192.0.2.2","Type":"IP_DOMAIN","Weight":50},
                {"Record":"Origin.Example.Net","Type":"IP_DOMAIN","Weight":0}
            ]
        });
        let update=weight_payload(&group,&c,"ORIGIN.EXAMPLE.NET.").unwrap();
        assert_eq!(update["Type"],"HTTP");
        assert_eq!(update["Records"][0]["Weight"],0);
        assert_eq!(update["Records"][1]["Weight"],100);
        assert_eq!(update["Records"][1]["Record"],"Origin.Example.Net");
        group["Records"][0]["Record"]=json!("origin.example.net.");
        assert!(weighted_group(&group,&c).is_err());
        group["Records"][0]["Record"]=json!("192.0.2.3");
        assert!(weighted_group(&group,&c).is_err());
    }
    #[test]fn safe_weights(){
        let mut c=crate::tests::config();c.origin_mode=OriginMode::GroupMembers;c.origin_group_id="og-test".into();
        let mut g=json!({"GroupId":"og-test","Type":"HTTP","HostHeader":"origin.example.com","References":[{"InstanceType":"acceleration-domain","InstanceName":c.domain,"ZoneId":c.zone_id}],"Records":[{"Record":"192.0.2.1","Type":"IP_DOMAIN","Weight":100,"RecordId":"r1"},{"Record":"192.0.2.2","Type":"IP_DOMAIN","Weight":0},{"Record":"192.0.2.3","Type":"IP_DOMAIN","Weight":0}]});
        assert_eq!(weighted_group(&g,&c).unwrap().1,"192.0.2.1");
        let p=weight_payload(&g,&c,"192.0.2.2").unwrap();assert_eq!(p["Records"][0]["Weight"],0);assert_eq!(p["Records"][1]["Weight"],100);assert_eq!(p["Records"][0]["RecordId"],"r1");assert_eq!(p["HostHeader"],"origin.example.com");
        let mut general=g.clone();general["Type"]=json!("GENERAL");
        assert!(weight_payload(&general,&c,"192.0.2.2").unwrap().get("HostHeader").is_none());
        let mut incomplete=g.clone();incomplete.as_object_mut().unwrap().remove("HostHeader");
        assert!(weight_payload(&incomplete,&c,"192.0.2.2").is_err());
        g["Records"][2]["Weight"]=json!(100);assert!(weight_payload(&g,&c,"192.0.2.2").is_err());
        g["Records"][2]["Weight"]=json!(0);g["References"].as_array_mut().unwrap().push(json!({}));assert!(weight_payload(&g,&c,"192.0.2.2").is_err());
    }
}
