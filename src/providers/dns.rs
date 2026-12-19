//! Ordinary public DNS adapters. Discover existing records and provision a proved missing owner/type.
use super::*;
use anyhow::Context;
use crate::model::{dns_relative_name,dns_target_type,valid_target};
use roxmltree::{Document,Node};

const PAGE:u64=100;
const ROUTE53_HOST:&str="route53.amazonaws.com";
const ROUTE53_PATH:&str="/2013-04-01/hostedzone";
fn field<'a>(row:&'a Value,key:&str)->&'a str{row.get(key).and_then(Value::as_str).unwrap_or("")}
fn list<'a>(row:&'a Value,path:&str)->Result<&'a [Value]>{
    row.pointer(path).and_then(Value::as_array).map(Vec::as_slice).ok_or_else(||anyhow!("DNS API 响应缺少记录列表"))
}
fn domain_name(raw:&str)->Option<String>{
    let name=canonical_target(raw.trim());
    (valid_target(&name)&&name.parse::<std::net::IpAddr>().is_err()).then_some(name)
}
fn fqdn(rr:&str,zone:&str)->Option<String>{
    if rr=="@"{domain_name(zone)}else if rr.is_empty(){None}else{domain_name(&format!("{rr}.{zone}"))}
}
fn record_type(cfg:&Config)->Result<&'static str>{
    let typ=match cfg.dns_type(){Some("A")=>"A",Some("AAAA")=>"AAAA",Some("CNAME")=>"CNAME",_=>bail!("无效的 DNS 记录类型")};
    ensure!(cfg.managed_origins().all(|o|dns_target_type(&o.target)==Some(typ)&&o.target!=cfg.domain),"DNS 候选地址的类型与记录不符");
    Ok(typ)
}
fn validate_target(typ:&str,target:&str)->Result<String>{
    let target=canonical_target(target);
    ensure!(dns_target_type(&target)==Some(typ),"DNS 记录类型与记录值不符");
    Ok(target)
}
fn record_id(row:&Value,provider:Provider)->Option<String>{
    match provider{
        Provider::Dnspod=>row.get("RecordId")?.as_u64().filter(|v|*v>0&&*v<=i64::MAX as u64).map(|v|v.to_string()),
        Provider::AlibabaDns=>{
            let id=field(row,"RecordId");
            (!id.is_empty()&&id.len()<=128&&id.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')).then(||id.to_owned())
        }
        _=>None
    }
}
fn record_name(row:&Value,provider:Provider,zone:&str)->Option<String>{
    if provider==Provider::AlibabaDns&&domain_name(field(row,"DomainName")).as_deref()!=Some(zone){return None}
    fqdn(field(row,if provider==Provider::Dnspod{"Name"}else{"RR"}),zone)
}
fn enabled(row:&Value,provider:Provider)->bool{
    field(row,"Status").eq_ignore_ascii_case(if provider==Provider::Dnspod{"ENABLE"}else{"Enable"})
}
fn disabled(row:&Value)->bool{field(row,"Status").eq_ignore_ascii_case("disable")}
fn simple_row(row:&Value,provider:Provider,zone:&str)->Result<(String,String,String,String,u64)>{
    ensure!(enabled(row,provider),"DNS 记录未启用");
    let name=record_name(row,provider,zone).ok_or_else(||anyhow!("DNS 记录域名无效"))?;
    let id=record_id(row,provider).ok_or_else(||anyhow!("DNS 记录 ID 无效"))?;
    let typ=field(row,"Type");
    let target=validate_target(typ,field(row,"Value"))?;
    ensure!(target!=name,"DNS 记录不得指向自身");
    let ttl=row.get("TTL").and_then(Value::as_u64).filter(|v|*v>0&&*v<=2147483647).ok_or_else(||anyhow!("DNS 记录 TTL 无效"))?;
    if provider==Provider::Dnspod{
        ensure!(field(row,"LineId")=="0","DNSPod 仅支持默认解析线路");
        ensure!(row.get("Weight").is_none_or(|v|v.is_null()||v.as_u64()==Some(0)),"DNSPod 记录已设置权重");
        ensure!(field(row,"MonitorStatus").is_empty(),"DNSPod 记录已设置服务商健康监控");
    }else{
        ensure!(field(row,"Line")=="default","阿里云 DNS 仅支持默认解析线路");
        ensure!(row.get("Locked").and_then(Value::as_bool)!=Some(true),"阿里云 DNS 记录已锁定");
        ensure!(row.get("LbaStatus").and_then(Value::as_bool)!=Some(true),"阿里云 DNS 记录使用权重负载均衡");
    }
    Ok((name,id,typ.into(),target,ttl))
}
fn matching_row<'a>(cfg:&Config,rows:&'a [Value],typ:&str)->Result<&'a Value>{
    let mut matching=rows.iter().filter(|row|!disabled(row)&&field(row,"Type")==typ&&record_name(row,cfg.provider,&cfg.zone_id).as_deref()==Some(cfg.domain.as_str()));
    let row=if cfg.overwrites_selected_dns(){
        let mut selected=matching.filter(|row|record_id(row,cfg.provider).as_deref()==Some(cfg.record_id.as_str()));
        let row=selected.next().ok_or_else(||anyhow!("未找到指定 ID 的 DNS 记录"))?;
        ensure!(selected.next().is_none(),"DNS 记录 ID 不唯一，拒绝修改");
        row
    }else{
        let row=matching.next().ok_or_else(||anyhow!("未找到所选 DNS 记录"))?;
        ensure!(matching.next().is_none(),"同一域名与类型存在多条启用记录，拒绝修改");
        row
    };
    let (_,id,_,_,_)=simple_row(row,cfg.provider,&cfg.zone_id)?;
    ensure!(id==cfg.record_id,"DNS 记录 ID 与配置不符");
    Ok(row)
}
fn observed_row(cfg:&Config,rows:&[Value],trace:String)->Result<Observed>{
    let typ=record_type(cfg)?;
    let row=matching_row(cfg,rows,typ)?;
    let (_,_,record_type,target,_)=simple_row(row,cfg.provider,&cfg.zone_id)?;
    Ok(Observed{target,record_type,request_id:trace,metadata:row.clone()})
}
fn dnspod_params(cfg:&Config,target:&str,old:&Observed)->Result<Value>{
    let (name,id,typ,_,_)=simple_row(&old.metadata,Provider::Dnspod,&cfg.zone_id)?;
    ensure!(name==cfg.domain&&id==cfg.record_id&&typ==old.record_type&&record_type(cfg)?==typ,"DNSPod 记录与已读取的配置不符");
    let value=validate_target(&typ,target)?;
    Ok(json!({"Domain":cfg.zone_id,"RecordId":id.parse::<u64>()?,"FieldList":[{"Key":"value","Value":value}]}))
}
fn alidns_params(cfg:&Config,target:&str,old:&Observed)->Result<BTreeMap<String,String>>{
    let (name,id,typ,_,ttl)=simple_row(&old.metadata,Provider::AlibabaDns,&cfg.zone_id)?;
    ensure!(name==cfg.domain&&id==cfg.record_id&&typ==old.record_type&&record_type(cfg)?==typ,"阿里云 DNS 记录与已读取的配置不符");
    let value=validate_target(&typ,target)?;
    Ok(BTreeMap::from([
        ("RecordId".into(),id),("RR".into(),field(&old.metadata,"RR").into()),("Type".into(),typ),
        ("Value".into(),value),("TTL".into(),ttl.to_string()),("Line".into(),field(&old.metadata,"Line").into())
    ]))
}
fn ensure_complete(v:&Value,rows:&[Value],count_path:&str)->Result<()>{
    let total=v.pointer(count_path).and_then(Value::as_u64).ok_or_else(||anyhow!("DNS API 响应缺少记录总数"))?;
    ensure!(total==rows.len() as u64,"DNS 记录查询结果不完整，拒绝修改");
    Ok(())
}
fn require_alidns_first_page(v:&Value)->Result<()> {
    // The vendor returns PageNumber independently of TotalCount. A response
    // for another page cannot prove this requested scope is empty.
    ensure!(v.get("PageNumber").and_then(Value::as_u64)==Some(1),
        "阿里云 DNS 返回的分页与请求不一致，拒绝修改");
    Ok(())
}
pub(super) async fn read(client:&Client,cfg:&Config,creds:&Credentials)->Result<Observed>{
    let typ=record_type(cfg)?;
    match cfg.provider{
        Provider::Dnspod=>{
            let rr=dns_relative_name(&cfg.domain,&cfg.zone_id).ok_or_else(||anyhow!("DNSPod 主域名不匹配"))?;
            let v=tencent(client,creds,"DescribeRecordList",json!({"Domain":cfg.zone_id,"SubDomain":rr,"RecordType":typ,"Offset":0,"Limit":PAGE,"ErrorOnEmpty":"no"})).await?;
            let rows=list(&v,"/RecordList")?;
            ensure_complete(&v,rows,"/RecordCountInfo/TotalCount")?;
            observed_row(cfg,rows,request_id(&v)?)
        }
        Provider::AlibabaDns=>{
            let rr=dns_relative_name(&cfg.domain,&cfg.zone_id).ok_or_else(||anyhow!("阿里云 DNS 主域名不匹配"))?;
            let params=BTreeMap::from([
                ("DomainName".into(),cfg.zone_id.clone()),("SearchMode".into(),"COMBINATION".into()),
                ("RRKeyWord".into(),rr),("Type".into(),typ.into()),("PageNumber".into(),"1".into()),("PageSize".into(),PAGE.to_string())
            ]);
            let v=alibaba(client,cfg,creds,Method::POST,"DescribeDomainRecords",params).await?;
            require_alidns_first_page(&v)?;
            let rows=list(&v,"/DomainRecords/Record")?;
            ensure_complete(&v,rows,"/TotalCount")?;
            observed_row(cfg,rows,request_id(&v)?)
        }
        Provider::Route53=>route53_read(client,cfg,creds).await,
        _=>bail!("不支持的 DNS 供应商")
    }
}
pub(super) async fn write(client:&Client,cfg:&Config,creds:&Credentials,target:&str,old:&Observed)->Result<String>{
    match cfg.provider{
        Provider::Dnspod=>{
            let v=tencent(client,creds,"ModifyRecordFields",dnspod_params(cfg,target,old)?).await?;
            ensure!(record_id(&v,Provider::Dnspod).as_deref()==Some(cfg.record_id.as_str()),"DNSPod 返回的记录 ID 与请求不符");
            request_id(&v)
        }
        Provider::AlibabaDns=>{
            let v=alibaba(client,cfg,creds,Method::POST,"UpdateDomainRecord",alidns_params(cfg,target,old)?).await?;
            ensure!(record_id(&v,Provider::AlibabaDns).as_deref()==Some(cfg.record_id.as_str()),"阿里云 DNS 返回的记录 ID 与请求不符");
            request_id(&v)
        }
        Provider::Route53=>route53_write(client,cfg,creds,target,old).await,
        _=>bail!("不支持的 DNS 供应商")
    }
}

fn vendor_lookup_result(cfg:&Config, typ:&str, response:&Value)->Result<DnsLookup> {
    let (rows_path,count_path)=match cfg.provider{
        Provider::Dnspod=>("/RecordList","/RecordCountInfo/TotalCount"),
        Provider::AlibabaDns=>("/DomainRecords/Record","/TotalCount"),
        _=>bail!("当前供应商不属于此 DNS 查询"),
    };
    let rows=list(response,rows_path)?;
    ensure_complete(response,rows,count_path)?;
    let trace=request_id(response)?;
    let mut found=Vec::new();
    for row in rows {
        ensure!(record_name(row,cfg.provider,&cfg.zone_id).as_deref()==Some(cfg.domain.as_str()),"DNS 精确查询返回其它或无效名称");
        let present=field(row,"Type");
        ensure!(compatible_dns_owner(typ,present,cfg.domain==cfg.zone_id),"同名 DNS 记录与所选类型冲突，或有特殊解析配置");
        if cfg.provider==Provider::Dnspod{
            ensure!(field(row,"LineId")=="0"&&row.get("Weight").is_none_or(|v|v.is_null()||v.as_u64()==Some(0))&&field(row,"MonitorStatus").is_empty(),"DNSPod 同名记录存在非默认线路、权重或监控");
        }else{
            ensure!(field(row,"Line")=="default"&&row.get("Locked").and_then(Value::as_bool)!=Some(true)&&row.get("LbaStatus").and_then(Value::as_bool)!=Some(true),"阿里云 DNS 同名记录有特殊线路、锁定或负载均衡");
        }
        if present==typ {
            let (_,id,record_type,target,_)=simple_row(row,cfg.provider,&cfg.zone_id)?;
            found.push((id,Observed{target,record_type,request_id:trace.clone(),metadata:row.clone()}));
        } else if matches!(present,"A"|"AAAA"){
            simple_row(row,cfg.provider,&cfg.zone_id)?;
        }
    }
    scoped_dns_identity(cfg,found)
}
pub(super) async fn lookup_dns(client:&Client,cfg:&Config,creds:&Credentials,typ:&str)->Result<DnsLookup>{
    if cfg.provider==Provider::Route53 {
        let zone=checked_zone(client,creds,&cfg.zone_id).await?;
        ensure!(dns_relative_name(&cfg.domain,&zone).is_some(),"Route 53 域名不属于指定 Hosted Zone");
        let params=BTreeMap::from([("name".into(),format!("{}.",cfg.domain)),("maxitems".into(),PAGE.to_string())]);
        let (xml,trace)=route53_request(client,creds,Method::GET,&format!("{ROUTE53_PATH}/{}/rrset",cfg.zone_id),params,"").await?;
        return route53_lookup_result(cfg,typ,&zone,&xml,trace);
    }
    let rr=dns_relative_name(&cfg.domain,&cfg.zone_id).ok_or_else(||anyhow!("DNS 名称不属于主域名"))?;
    // Do not filter by type, line, or status: any can hide conflicts.
    let v=match cfg.provider{
        Provider::Dnspod=>tencent(client,creds,"DescribeRecordList",json!({"Domain":cfg.zone_id,"SubDomain":rr,"Offset":0,"Limit":PAGE,"ErrorOnEmpty":"no"})).await?,
        Provider::AlibabaDns=>alibaba(client,cfg,creds,Method::POST,"DescribeDomainRecords",BTreeMap::from([
            ("DomainName".into(),cfg.zone_id.clone()),("SearchMode".into(),"COMBINATION".into()),
            ("RRKeyWord".into(),rr),("PageNumber".into(),"1".into()),("PageSize".into(),PAGE.to_string()),
        ])).await?,
        _=>bail!("不支持的 DNS 供应商"),
    };
    if cfg.provider==Provider::AlibabaDns {require_alidns_first_page(&v)?;}
    vendor_lookup_result(cfg,typ,&v)
}
fn dnspod_create_params(cfg:&Config,typ:&str,target:&str)->Result<Value>{
    let rr=dns_relative_name(&cfg.domain,&cfg.zone_id).ok_or_else(||anyhow!("DNSPod 名称不属于主域名"))?;
    Ok(json!({"Domain":cfg.zone_id,"SubDomain":rr,"RecordType":typ,"RecordLine":"默认","RecordLineId":"0","Value":target,"TTL":NEW_DNS_TTL_SECONDS}))
}
fn alidns_create_params(cfg:&Config,typ:&str,target:&str)->Result<BTreeMap<String,String>>{
    let rr=dns_relative_name(&cfg.domain,&cfg.zone_id).ok_or_else(||anyhow!("阿里云 DNS 名称不属于主域名"))?;
    Ok(BTreeMap::from([("DomainName".into(),cfg.zone_id.clone()),("RR".into(),rr),("Type".into(),typ.into()),
        ("Value".into(),target.into()),("TTL".into(),NEW_DNS_TTL_SECONDS.to_string()),("Line".into(),"default".into())]))
}
fn created_vendor_identity(response:&Value,provider:Provider)->Result<DnsCreated>{
    let record_id=record_id(response,provider).ok_or_else(||anyhow!("DNS 创建未返回有效记录 ID；须先核对云端状态，不可重发"))?;
    Ok(DnsCreated{record_id,request_id:request_id(response)?})
}
pub(super) async fn create_dns(client:&Client,cfg:&Config,creds:&Credentials,typ:&str,target:&str)->Result<DnsCreated>{
    match cfg.provider{
        Provider::Dnspod=>{
            let v=tencent(client,creds,"CreateRecord",dnspod_create_params(cfg,typ,target)?).await?;
            created_vendor_identity(&v,cfg.provider)
        }
        Provider::AlibabaDns=>{
            let v=alibaba(client,cfg,creds,Method::POST,"AddDomainRecord",alidns_create_params(cfg,typ,target)?).await?;
            created_vendor_identity(&v,cfg.provider)
        }
        Provider::Route53=>{
            let body=route53_create_payload(cfg,typ,target);
            let (xml,trace)=route53_request(client,creds,Method::POST,&format!("{ROUTE53_PATH}/{}/rrset",cfg.zone_id),BTreeMap::new(),&body).await?;
            Ok(DnsCreated{record_id:typ.to_owned(),request_id:route53_change_ack(&xml,trace)?})
        }
        _=>bail!("不支持的 DNS 供应商"),
    }
}

fn scope_item(name:&str,id:&str)->Value{json!({"name":name,"id":id})}
fn item(name:&str,zone:&str,id:&str,typ:&str,target:&str,ttl:u64)->Value{
    json!({"domain":name,"zone_id":zone,"record_id":id,"origin_type":typ,"origin":target,"status":"DNS only","ttl":ttl})
}
fn result(kind:&str,items:Vec<Value>,next:Option<String>)->Value{
    json!({"kind":kind,"items":items,"next":next,"groups":[],"group_next":null})
}
fn next_page(total:Option<u64>,offset:u64,len:usize)->Option<String>{
    let more=total.map_or(len as u64==PAGE,|n|offset+PAGE<n);
    (more&&len>0).then(||(offset+PAGE).to_string())
}
fn list_items(rows:&[Value],provider:Provider,zone:&str,allow_overwrite:bool)->Vec<Value>{
    let mut counts=std::collections::HashMap::new();
    for row in rows.iter().filter(|r|!disabled(r)&&matches!(field(r,"Type"),"A"|"AAAA"|"CNAME")){
        if let Some(name)=record_name(row,provider,zone){*counts.entry((name,field(row,"Type"))).or_insert(0usize)+=1;}
    }
    rows.iter().filter_map(|row|{
        let (name,id,typ,target,ttl)=simple_row(row,provider,zone).ok()?;
        let unique=counts.get(&(name.clone(),typ.as_str()))==Some(&1);
        (unique||allow_overwrite&&matches!(typ.as_str(),"A"|"AAAA")).then(||item(&name,zone,&id,&typ,&target,ttl))
    }).collect()
}
pub(super) async fn discover(client:&Client,i:&DiscoverInput,creds:&Credentials)->Result<Value>{
    if i.provider==Provider::Route53{return route53_discover(client,i,creds).await}
    let offset=if i.cursor.is_empty(){0}else{i.cursor.parse::<u64>().context("无效 DNS 分页参数")?};
    ensure!(offset<=100000&&offset%PAGE==0,"无效 DNS 分页参数");
    let zone=if i.scope.is_empty(){String::new()}else{domain_name(&i.scope).ok_or_else(||anyhow!("DNS 主域名无效"))?};
    let scopes=zone.is_empty();
    let (v,rows_path,total_path)=match i.provider{
        Provider::Dnspod=>{
            let v=if scopes{tencent(client,creds,"DescribeDomainList",json!({"Type":"ALL","Offset":offset,"Limit":PAGE})).await?}
                else{tencent(client,creds,"DescribeRecordList",json!({"Domain":zone,"Offset":offset,"Limit":PAGE,"ErrorOnEmpty":"no"})).await?};
            if scopes{(v,"/DomainList","/DomainCountInfo/DomainTotal")}else{(v,"/RecordList","/RecordCountInfo/TotalCount")}
        },
        Provider::AlibabaDns=>{
            let cfg=discovery::config(i)?;
            let mut params=BTreeMap::from([("PageNumber".into(),(offset/PAGE+1).to_string()),("PageSize".into(),PAGE.to_string())]);
            if !scopes{params.insert("DomainName".into(),zone.clone());}
            let v=alibaba(client,&cfg,creds,Method::POST,if scopes{"DescribeDomains"}else{"DescribeDomainRecords"},params).await?;
            (v,if scopes{"/Domains/Domain"}else{"/DomainRecords/Record"},"/TotalCount")
        },
        _=>bail!("不支持的 DNS 供应商")
    };
    let rows=list(&v,rows_path)?;
    let items=if scopes{
        rows.iter().filter_map(|row|{
            let keys=if i.provider==Provider::Dnspod{["Punycode","Name"]}else{["PunyCode","DomainName"]};
            let name=keys.into_iter().find_map(|key|domain_name(field(row,key)))?;
            Some(scope_item(&name,&name))
        }).collect()
    }else{list_items(rows,i.provider,&zone,i.allow_overwrite)};
    Ok(result(if scopes{"scopes"}else{"domains"},items,next_page(v.pointer(total_path).and_then(Value::as_u64),offset,rows.len())))
}

fn child<'a,'i>(node:Node<'a,'i>,name:&str)->Option<Node<'a,'i>>{node.children().find(|n|n.has_tag_name(name))}
fn child_text<'a,'i>(node:Node<'a,'i>,name:&str)->Option<&'a str>{child(node,name)?.text()}
fn zone_id(raw:&str)->Option<&str>{
    let id=raw.strip_prefix("/hostedzone/").unwrap_or(raw);
    (id.starts_with('Z')&&id.len()<=32&&id.bytes().all(|b|b.is_ascii_uppercase()||b.is_ascii_digit())).then_some(id)
}
fn public_zone(node:Node<'_,'_>)->Option<(String,String)>{
    let id=zone_id(child_text(node,"Id")?)?.to_owned();
    let name=domain_name(child_text(node,"Name")?)?;
    if child_text(child(node,"Config")?,"PrivateZone")!=Some("false"){return None}
    Some((id,name))
}
fn parse_rrset(node:Node<'_,'_>)->Result<(String,String,String,u64,String,String)>{
    // A simple RRset contains only these four fields. Reject alias and every routing policy.
    ensure!(node.children().filter(Node::is_element).all(|n|matches!(n.tag_name().name(),"Name"|"Type"|"TTL"|"ResourceRecords")),"Route 53 仅支持普通单值记录集");
    let raw_name=child_text(node,"Name").ok_or_else(||anyhow!("Route 53 记录缺少 Name"))?;
    let name=domain_name(raw_name).ok_or_else(||anyhow!("Route 53 记录名称无效"))?;
    let typ=child_text(node,"Type").ok_or_else(||anyhow!("Route 53 记录缺少 Type"))?;
    let ttl=child_text(node,"TTL").and_then(|t|t.parse::<u64>().ok()).filter(|v|*v<=2147483647).ok_or_else(||anyhow!("Route 53 记录 TTL 无效"))?;
    let values=child(node,"ResourceRecords").ok_or_else(||anyhow!("Route 53 记录集缺少记录值"))?;
    let mut records=values.children().filter(Node::is_element);
    let entry=records.next().filter(|n|n.has_tag_name("ResourceRecord")).ok_or_else(||anyhow!("Route 53 记录值为空"))?;
    ensure!(records.next().is_none(),"Route 53 仅支持单值记录集");
    let raw=child_text(entry,"Value").ok_or_else(||anyhow!("Route 53 缺少记录值"))?;
    let target=validate_target(typ,raw)?;
    ensure!(target!=name,"DNS 记录不得指向自身");
    Ok((name,typ.into(),target,ttl,raw_name.into(),raw.into()))
}
async fn route53_request(client:&Client,creds:&Credentials,method:Method,path:&str,params:BTreeMap<String,String>,body:&str)->Result<(String,String)>{
    let query=encoded_query(&params);
    let date=Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let mut headers=BTreeMap::from([("host".into(),ROUTE53_HOST.into()),("x-amz-date".into(),date.clone()),("x-amz-content-sha256".into(),sha(body.as_bytes()))]);
    if method==Method::POST{headers.insert("content-type".into(),"application/xml".into());}
    let auth=extended::aws_sign_service("route53",method.as_str(),path,&query,&headers,body,creds,&date);
    let url=if query.is_empty(){format!("https://{ROUTE53_HOST}{path}")}else{format!("https://{ROUTE53_HOST}{path}?{query}")};
    let mut req=client.request(method,provider_transport_url(url)).header("authorization",auth);
    for(k,v)in headers{req=req.header(k.as_str(),v);}
    let response=req.body(body.to_owned()).send().await.map_err(transport_error)?;
    let status=response.status();
    let trace=["x-amzn-requestid","x-amz-request-id"].into_iter().find_map(|key|response.headers().get(key)?.to_str().ok()).unwrap_or("").to_owned();
    ensure!(status.is_success(),"Route 53 API HTTP {}（RequestId: {}）",status.as_u16(),safe_code(&trace));
    let xml=response.text().await.map_err(transport_error)?;
    Ok((xml,trace))
}
async fn checked_zone(client:&Client,creds:&Credentials,id:&str)->Result<String>{
    ensure!(zone_id(id)==Some(id),"Route 53 Hosted Zone ID 无效");
    let (xml,_)=route53_request(client,creds,Method::GET,&format!("{ROUTE53_PATH}/{id}"),BTreeMap::new(),"").await?;
    let doc=Document::parse(&xml)?;
    let root=doc.root_element();
    ensure!(root.has_tag_name("GetHostedZoneResponse"),"Route 53 域名响应无效");
    let (actual,name)=child(root,"HostedZone").and_then(public_zone).ok_or_else(||anyhow!("Route 53 仅支持公网 Hosted Zone"))?;
    ensure!(actual==id,"Route 53 Hosted Zone ID 不符");
    Ok(name)
}
fn route53_observed(cfg:&Config,xml:&str,trace:String)->Result<Observed>{
    let doc=Document::parse(xml)?;
    let root=doc.root_element();
    ensure!(root.has_tag_name("ListResourceRecordSetsResponse"),"Route 53 记录响应无效");
    let sets=child(root,"ResourceRecordSets").ok_or_else(||anyhow!("Route 53 缺少记录集"))?;
    let mut matching=sets.children().filter(|n|n.has_tag_name("ResourceRecordSet")&&child_text(*n,"Name").and_then(domain_name).as_deref()==Some(cfg.domain.as_str())&&child_text(*n,"Type")==Some(cfg.record_id.as_str()));
    let node=matching.next().ok_or_else(||anyhow!("Route 53 未找到配置的 DNS 记录"))?;
    ensure!(matching.next().is_none(),"Route 53 同名同类型记录集不唯一");
    if child_text(root,"IsTruncated")==Some("true"){
        ensure!(child_text(root,"NextRecordName").and_then(domain_name).as_deref()!=Some(cfg.domain.as_str())||child_text(root,"NextRecordType")!=Some(cfg.record_id.as_str()),"Route 53 同名同类型记录集不唯一");
    }
    let (name,typ,target,ttl,raw_name,raw)=parse_rrset(node)?;
    ensure!(name==cfg.domain&&typ==cfg.record_id&&record_type(cfg)?==typ,"Route 53 记录与配置不符");
    Ok(Observed{target,record_type:typ,request_id:trace,metadata:json!({"name":raw_name,"value":raw,"ttl":ttl,"zone":cfg.zone_id})})
}
fn route53_name_key(name:&str)->String {
    // Route 53 compares labels from the root out, including separating dots.
    format!("{}.",canonical_target(name).rsplit('.').collect::<Vec<_>>().join("."))
}
fn route53_lookup_result(cfg:&Config,typ:&str,zone:&str,xml:&str,trace:String)->Result<DnsLookup>{
    let doc=Document::parse(xml)?;
    let root=doc.root_element();
    ensure!(root.has_tag_name("ListResourceRecordSetsResponse"),"Route 53 记录响应无效");
    let sets=child(root,"ResourceRecordSets").ok_or_else(||anyhow!("Route 53 缺少记录集"))?;
    let key=route53_name_key(&cfg.domain);
    match child_text(root,"IsTruncated"){
        Some("false")=>{},
        Some("true")=>{
            let next=child_text(root,"NextRecordName").filter(|s|!s.is_empty())
                .ok_or_else(||anyhow!("Route 53 缺少下一记录名称"))?;
            let complete_owner=route53_name_key(next)>key;
            ensure!(complete_owner&&sets.children().any(|n|n.is_element()),"Route 53 同名查询未读完，无法判定缺失");
        }
        _=>bail!("Route 53 分页状态缺失或无效"),
    }
    let mut found=Vec::new();
    for row in sets.children().filter(Node::is_element){
        ensure!(row.has_tag_name("ResourceRecordSet"),"Route 53 记录结构无效");
        let name=child_text(row,"Name").filter(|s|!s.is_empty()).ok_or_else(||anyhow!("Route 53 记录缺少名称"))?;
        let name=canonical_target(name);
        ensure!(route53_name_key(&name)>=key,"Route 53 返回了查询起点之前的记录");
        if name!=cfg.domain{continue;}
        let present=child_text(row,"Type").ok_or_else(||anyhow!("Route 53 记录缺少类型"))?;
        ensure!(compatible_dns_owner(typ,present,cfg.domain==zone),"Route 53 同名记录类型冲突或非普通配置");
        ensure!(row.children().filter(Node::is_element).all(|n|matches!(n.tag_name().name(),"Name"|"Type"|"TTL"|"ResourceRecords")),"Route 53 同名记录有 Alias 或特殊解析策略");
        if present==typ||matches!(present,"A"|"AAAA"){
            let (_,record_type,target,ttl,raw_name,raw)=parse_rrset(row)?;
            if present==typ{
                found.push((typ.to_owned(),Observed{target,record_type,request_id:trace.clone(),metadata:json!({"name":raw_name,"value":raw,"ttl":ttl,"zone":cfg.zone_id})}));
            }
        }
    }
    scoped_dns_identity(cfg,found)
}
async fn route53_read(client:&Client,cfg:&Config,creds:&Credentials)->Result<Observed>{
    let zone=checked_zone(client,creds,&cfg.zone_id).await?;
    ensure!(dns_relative_name(&cfg.domain,&zone).is_some(),"Route 53 域名不属于指定 Hosted Zone");
    let params=BTreeMap::from([("name".into(),format!("{}.",cfg.domain)),("type".into(),cfg.record_id.clone()),("maxitems".into(),"2".into())]);
    let (xml,trace)=route53_request(client,creds,Method::GET,&format!("{ROUTE53_PATH}/{}/rrset",cfg.zone_id),params,"").await?;
    route53_observed(cfg,&xml,trace)
}
fn xml_escape(raw:&str)->String{raw.replace('&',"&amp;").replace('<',"&lt;").replace('>',"&gt;")}
fn rrset_xml(name:&str,typ:&str,ttl:u64,value:&str)->String{
    format!("<ResourceRecordSet><Name>{}</Name><Type>{typ}</Type><TTL>{ttl}</TTL><ResourceRecords><ResourceRecord><Value>{}</Value></ResourceRecord></ResourceRecords></ResourceRecordSet>",xml_escape(name),xml_escape(value))
}
fn route53_payload(cfg:&Config,target:&str,old:&Observed)->Result<String>{
    let name=field(&old.metadata,"name");
    let previous=field(&old.metadata,"value");
    let ttl=old.metadata.get("ttl").and_then(Value::as_u64).filter(|v|*v<=2147483647).ok_or_else(||anyhow!("Route 53 缺少原记录 TTL"))?;
    let typ=&old.record_type;
    ensure!(domain_name(name).as_deref()==Some(cfg.domain.as_str())&&field(&old.metadata,"zone")==cfg.zone_id&&typ==&cfg.record_id&&record_type(cfg)?==typ.as_str(),"Route 53 记录与已读取的配置不符");
    ensure!(validate_target(typ,previous)?==old.target,"Route 53 原记录值不符");
    let mut value=validate_target(typ,target)?;
    if typ=="CNAME"{value.push('.');}
    // DELETE + CREATE is atomic and fails if the original set changed after reading it.
    let old_xml=rrset_xml(name,typ,ttl,previous);
    let new_xml=rrset_xml(name,typ,ttl,&value);
    Ok(format!("<ChangeResourceRecordSetsRequest xmlns=\"https://route53.amazonaws.com/doc/2013-04-01/\"><ChangeBatch><Changes><Change><Action>DELETE</Action>{old_xml}</Change><Change><Action>CREATE</Action>{new_xml}</Change></Changes></ChangeBatch></ChangeResourceRecordSetsRequest>"))
}
fn route53_create_payload(cfg:&Config,typ:&str,target:&str)->String{
    let value=if typ=="CNAME"{format!("{target}.")}else{target.to_owned()};
    let record=rrset_xml(&format!("{}.",cfg.domain),typ,NEW_DNS_TTL_SECONDS,&value);
    format!("<ChangeResourceRecordSetsRequest xmlns=\"https://route53.amazonaws.com/doc/2013-04-01/\"><ChangeBatch><Changes><Change><Action>CREATE</Action>{record}</Change></Changes></ChangeBatch></ChangeResourceRecordSetsRequest>")
}
fn route53_change_ack(xml:&str,trace:String)->Result<String>{
    let doc=Document::parse(xml)?;
    let root=doc.root_element();
    ensure!(root.has_tag_name("ChangeResourceRecordSetsResponse"),"Route 53 变更响应无效");
    let change=child(root,"ChangeInfo").and_then(|n|child_text(n,"Id")).filter(|s|!s.is_empty()).ok_or_else(||anyhow!("Route 53 未返回变更 ID"))?;
    Ok(if trace.is_empty(){safe_code(change)}else{safe_code(&trace)})
}
async fn route53_write(client:&Client,cfg:&Config,creds:&Credentials,target:&str,old:&Observed)->Result<String>{
    let body=route53_payload(cfg,target,old)?;
    let (xml,trace)=route53_request(client,creds,Method::POST,&format!("{ROUTE53_PATH}/{}/rrset",cfg.zone_id),BTreeMap::new(),&body).await?;
    route53_change_ack(&xml,trace)
}
fn route53_next(root:Node<'_,'_>,scopes:bool)->Result<Option<String>>{
    if child_text(root,"IsTruncated")!=Some("true"){return Ok(None)}
    let params=if scopes{
        BTreeMap::from([("marker",child_text(root,"NextMarker").filter(|s|!s.is_empty()).ok_or_else(||anyhow!("Route 53 缺少分页标识"))?)])
    }else{
        let mut params=BTreeMap::from([
            ("name",child_text(root,"NextRecordName").ok_or_else(||anyhow!("Route 53 缺少下一记录名称"))?),
            ("type",child_text(root,"NextRecordType").ok_or_else(||anyhow!("Route 53 缺少下一记录类型"))?)
        ]);
        if let Some(id)=child_text(root,"NextRecordIdentifier").filter(|s|!s.is_empty()){params.insert("identifier",id);}
        params
    };
    Ok(Some(hex::encode(serde_json::to_vec(&params)?)))
}
fn route53_cursor(cursor:&str,scopes:bool)->Result<BTreeMap<String,String>>{
    if cursor.is_empty(){return Ok(BTreeMap::new())}
    ensure!(cursor.len()<=4096,"Route 53 分页标识过长");
    let params:BTreeMap<String,String>=serde_json::from_slice(&hex::decode(cursor)?)?;
    if scopes{
        ensure!(params.len()==1&&params.get("marker").is_some_and(|s|!s.is_empty()&&s.len()<=1024),"Route 53 分页标识无效");
    }else{
        ensure!(params.keys().all(|k|matches!(k.as_str(),"name"|"type"|"identifier"))&&params.get("name").is_some_and(|s|!s.is_empty()&&s.len()<=1024)&&params.get("type").is_some_and(|s|!s.is_empty()&&s.len()<=16)&&params.get("identifier").is_none_or(|s|!s.is_empty()&&s.len()<=128),"Route 53 分页标识无效");
    }
    Ok(params)
}
async fn route53_discover(client:&Client,i:&DiscoverInput,creds:&Credentials)->Result<Value>{
    let scopes=i.scope.is_empty();
    let mut params=route53_cursor(&i.cursor,scopes)?;
    params.insert("maxitems".into(),PAGE.to_string());
    let path=if scopes{ROUTE53_PATH.to_owned()}else{
        ensure!(zone_id(&i.scope)==Some(i.scope.as_str()),"Route 53 Hosted Zone ID 无效");
        checked_zone(client,creds,&i.scope).await?;
        format!("{ROUTE53_PATH}/{}/rrset",i.scope)
    };
    let (xml,_)=route53_request(client,creds,Method::GET,&path,params,"").await?;
    let doc=Document::parse(&xml)?;
    let root=doc.root_element();
    ensure!(root.has_tag_name(if scopes{"ListHostedZonesResponse"}else{"ListResourceRecordSetsResponse"}),"Route 53 列表响应无效");
    let rows=child(root,if scopes{"HostedZones"}else{"ResourceRecordSets"}).ok_or_else(||anyhow!("Route 53 缺少资源列表"))?;
    let items=if scopes{
        rows.children().filter(|n|n.has_tag_name("HostedZone")).filter_map(|n|{
            let (id,name)=public_zone(n)?;Some(scope_item(&name,&id))
        }).collect()
    }else{
        rows.children().filter(|n|n.has_tag_name("ResourceRecordSet")).filter_map(|n|{
            let (name,typ,target,ttl,_,_)=parse_rrset(n).ok()?;Some(item(&name,&i.scope,&typ,&typ,&target,ttl))
        }).collect()
    };
    Ok(result(if scopes{"scopes"}else{"domains"},items,route53_next(root,scopes)?))
}

#[cfg(test)]
mod tests{
    use super::*;
    fn cfg(provider:Provider)->Config{
        let mut c=crate::tests::config();
        c.provider=provider;c.zone_id="example.com".into();c.record_id="42".into();c
    }
    fn pod()->Value{json!({"RecordId":42,"Name":"www","Type":"A","Value":"192.0.2.1","Status":"ENABLE","LineId":"0","Weight":null,"MonitorStatus":"","TTL":300,"Remark":"retain"})}
    fn ali()->Value{json!({"RecordId":"42","DomainName":"example.com","RR":"www","Type":"A","Value":"192.0.2.1","Status":"Enable","Line":"default","Locked":false,"TTL":120,"LbaStatus":false,"Remark":"retain"})}
    fn mock_exact_list(p:Provider,rows:Vec<Value>,total:u64)->Value{
        if p==Provider::Dnspod{json!({"RequestId":"trace","RecordList":rows,"RecordCountInfo":{"TotalCount":total}})}
        else{json!({"RequestId":"trace","DomainRecords":{"Record":rows},"TotalCount":total})}
    }
    #[test]
    fn dnspod_and_alidns_prove_missing_and_bind_only_the_scoped_id(){
        for (provider,row) in [(Provider::Dnspod,pod()),(Provider::AlibabaDns,ali())]{
            let mut c=cfg(provider);
            assert!(matches!(vendor_lookup_result(&c,"A",&mock_exact_list(provider,vec![],0)).unwrap(),DnsLookup::Absent));
            assert!(vendor_lookup_result(&c,"A",&mock_exact_list(provider,vec![],1)).is_err());
            assert!(vendor_lookup_result(&c,"A",&json!({"RequestId":"trace"})).is_err());
            let mut other=row.clone();other["RecordId"]=if provider==Provider::Dnspod{json!(43)}else{json!("43")};
            assert!(vendor_lookup_result(&c,"A",&mock_exact_list(provider,vec![other.clone()],1)).is_err());
            c.record_id.clear();
            let state=vendor_lookup_result(&c,"A",&mock_exact_list(provider,vec![other.clone()],1)).unwrap();
            match state{DnsLookup::Found{record_id,observed}=>{
                assert_eq!(record_id,"43");assert_eq!(observed.metadata["TTL"],row["TTL"]);
            },DnsLookup::Absent=>panic!("existing record must not look missing")}
            let many=mock_exact_list(provider,vec![row.clone(),other.clone()],2);
            assert!(vendor_lookup_result(&c,"A",&many).is_err());
            c.allow_overwrite=true;
            assert!(vendor_lookup_result(&c,"A",&many).is_err());
            c.record_id="42".into();
            assert!(matches!(vendor_lookup_result(&c,"A",&many).unwrap(),DnsLookup::Found{record_id,..} if record_id=="42"));
            let mut conflict=other;conflict["Type"]=json!("CNAME");conflict["Value"]=json!("elsewhere.example.net");
            assert!(vendor_lookup_result(&c,"A",&mock_exact_list(provider,vec![row.clone(),conflict],2)).is_err());
            let mut special=row.clone();special[if provider==Provider::Dnspod{"LineId"}else{"Line"}]=json!("regional");
            assert!(vendor_lookup_result(&c,"A",&mock_exact_list(provider,vec![special],1)).is_err());
            let mut disabled=row.clone();disabled["Status"]=json!("DISABLE");
            assert!(vendor_lookup_result(&c,"A",&mock_exact_list(provider,vec![disabled],1)).is_err());
        }
    }
    #[test]
    fn dnspod_and_alidns_create_only_ordinary_default_line_and_validate_ack(){
        let dn=cfg(Provider::Dnspod);
        assert_eq!(dnspod_create_params(&dn,"A","192.0.2.8").unwrap(),json!({"Domain":"example.com","SubDomain":"www","RecordType":"A","RecordLine":"默认","RecordLineId":"0","Value":"192.0.2.8","TTL":600}));
        assert_eq!(created_vendor_identity(&json!({"RequestId":"trace","RecordId":42}),Provider::Dnspod).unwrap().record_id,"42");
        assert!(created_vendor_identity(&json!({"RequestId":"trace","RecordId":0}),Provider::Dnspod).is_err());
        let ali=cfg(Provider::AlibabaDns);
        let vals=alidns_create_params(&ali,"AAAA","2001:db8::8").unwrap();
        assert_eq!(vals["TTL"],"600");assert_eq!(vals["Type"],"AAAA");assert_eq!(vals["Line"],"default");assert_eq!(vals["RR"],"www");
        assert_eq!(created_vendor_identity(&json!({"RequestId":"trace","RecordId":"abc"}),Provider::AlibabaDns).unwrap().record_id,"abc");
        assert!(created_vendor_identity(&json!({"RequestId":"trace"}),Provider::AlibabaDns).is_err());
    }
    #[test]
    fn route53_does_not_treat_a_truncated_or_nonordinary_owner_as_missing(){
        let mut c=cfg(Provider::Route53);c.zone_id="ZUNIT".into();c.record_id="A".into();
        let wrap=|rows:&str,page:&str|format!("<ListResourceRecordSetsResponse><ResourceRecordSets>{rows}</ResourceRecordSets>{page}</ListResourceRecordSetsResponse>");
        let no_more="<IsTruncated>false</IsTruncated>";
        let lookup=|rows:&str,page:&str|route53_lookup_result(&c,"A","example.com",&wrap(rows,page),String::new());
        assert!(matches!(lookup("",no_more).unwrap(),DnsLookup::Absent));
        assert!(lookup("","").is_err());
        let aaaa=rrset_xml("www.example.com.","AAAA",300,"2001:db8::1");
        assert!(matches!(lookup(&aaaa,no_more).unwrap(),DnsLookup::Absent));
        let later="<IsTruncated>true</IsTruncated><NextRecordName>zzz.example.com.</NextRecordName><NextRecordType>A</NextRecordType>";
        assert!(matches!(lookup(&aaaa,later).unwrap(),DnsLookup::Absent));
        let same="<IsTruncated>true</IsTruncated><NextRecordName>www.example.com.</NextRecordName><NextRecordType>A</NextRecordType>";
        assert!(lookup(&aaaa,same).is_err());
        assert!(lookup(&aaaa,"<IsTruncated>true</IsTruncated>").is_err());
        let a=rrset_xml("www.example.com.","A",123,"192.0.2.1");
        match lookup(&a,no_more).unwrap(){DnsLookup::Found{record_id,observed}=>{assert_eq!(record_id,"A");assert_eq!(observed.metadata["ttl"],123)},_=>panic!("expected Found")}
        let weighted=a.replace("<TTL>","<Weight>20</Weight><TTL>");
        assert!(lookup(&weighted,no_more).is_err());
        let alias="<ResourceRecordSet><Name>www.example.com.</Name><Type>A</Type><AliasTarget/></ResourceRecordSet>";
        assert!(lookup(alias,no_more).is_err());
        assert!(lookup(&rrset_xml("www.example.com.","CNAME",123,"backup.example.net."),no_more).is_err());
        let create=route53_create_payload(&c,"A","192.0.2.8");
        assert!(create.contains("<Action>CREATE</Action>")&&create.contains("<TTL>600</TTL>"));
        assert!(!create.contains("UPSERT")&&!create.contains("<Action>DELETE"));
        assert!(route53_change_ack("<ChangeResourceRecordSetsResponse/>",String::new()).is_err());
        assert!(route53_change_ack("<ChangeResourceRecordSetsResponse><ChangeInfo><Id>/change/C123</Id></ChangeInfo></ChangeResourceRecordSetsResponse>",String::new()).is_ok());
    }
    #[test]
    fn dnspod_only_updates_value_and_rejects_unsupported_records(){
        let c=cfg(Provider::Dnspod);let row=pod();
        let old=observed_row(&c,&[row.clone()],"req".into()).unwrap();
        assert_eq!(old.target,"192.0.2.1");
        assert_eq!(dnspod_params(&c,"192.0.2.2",&old).unwrap(),json!({"Domain":"example.com","RecordId":42,"FieldList":[{"Key":"value","Value":"192.0.2.2"}]}));
        for(key,value)in [("LineId",json!("90=0")),("MonitorStatus",json!("OK")),("Weight",json!(10)),("Status",json!("DISABLE")),("RecordId",json!(43)),("Name",json!("other")),("Type",json!("AAAA"))]{
            let mut bad=row.clone();bad[key]=value;assert!(observed_row(&c,&[bad],String::new()).is_err(),"{key}");
        }
        assert!(observed_row(&c,&[row.clone(),row.clone()],String::new()).is_err());
        let mut disabled=row.clone();disabled["Status"]=json!("DISABLE");
        assert!(observed_row(&c,&[row.clone(),disabled],String::new()).is_ok());
        assert!(dnspod_params(&c,"2001:db8::2",&old).is_err());
        assert_eq!(list_items(&[row],Provider::Dnspod,"example.com",false)[0]["domain"],"www.example.com");
    }
    #[test]
    fn alidns_preserves_ttl_line_and_type(){
        let c=cfg(Provider::AlibabaDns);let row=ali();
        let old=observed_row(&c,&[row.clone()],"req".into()).unwrap();
        let params=alidns_params(&c,"192.0.2.2",&old).unwrap();
        assert_eq!(params,BTreeMap::from([("RecordId".into(),"42".into()),("RR".into(),"www".into()),("Type".into(),"A".into()),("Value".into(),"192.0.2.2".into()),("TTL".into(),"120".into()),("Line".into(),"default".into())]));
        for(key,value)in [("DomainName",json!("other.com")),("Line",json!("telecom")),("Locked",json!(true)),("LbaStatus",json!(true)),("Status",json!("Disable")),("TTL",json!(0))]{
            let mut bad=row.clone();bad[key]=value;assert!(observed_row(&c,&[bad],String::new()).is_err(),"{key}");
        }
        assert!(observed_row(&c,&[row.clone(),row],String::new()).is_err());
    }
    #[test]
    fn explicit_overwrite_selects_only_the_configured_record(){
        for provider in [Provider::Dnspod,Provider::AlibabaDns]{
            let mut c=cfg(provider);let a=if provider==Provider::Dnspod{pod()}else{ali()};
            let mut b=a.clone();
            b["RecordId"]=if provider==Provider::Dnspod{json!(43)}else{json!("43")};
            b["Value"]=json!("192.0.2.3");
            assert!(observed_row(&c,&[a.clone(),b.clone()],String::new()).is_err());
            assert!(list_items(&[a.clone(),b.clone()],provider,"example.com",false).is_empty());
            c.allow_overwrite=true;
            let obs=observed_row(&c,&[b.clone(),a.clone()],String::new()).unwrap();
            assert_eq!(obs.target,"192.0.2.1");
            assert_eq!(record_id(&obs.metadata,provider).as_deref(),Some("42"));
            assert_eq!(list_items(&[a.clone(),b.clone()],provider,"example.com",true).len(),2);
            assert!(observed_row(&c,&[b],String::new()).is_err());
            assert!(observed_row(&c,&[a.clone(),a],String::new()).is_err());
        }
    }
    const ROUTE53_SIMPLE:&str=r#"<ListResourceRecordSetsResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><ResourceRecordSets><ResourceRecordSet><Name>www.example.com.</Name><Type>A</Type><TTL>120</TTL><ResourceRecords><ResourceRecord><Value>192.0.2.1</Value></ResourceRecord></ResourceRecords></ResourceRecordSet></ResourceRecordSets><IsTruncated>false</IsTruncated></ListResourceRecordSetsResponse>"#;
    #[test]
    fn route53_transaction_preserves_old_record_and_rejects_policies(){
        let mut c=cfg(Provider::Route53);c.zone_id="Z123".into();c.record_id="A".into();
        let old=route53_observed(&c,ROUTE53_SIMPLE,"request".into()).unwrap();
        let xml=route53_payload(&c,"192.0.2.2",&old).unwrap();
        let d=Document::parse(&xml).unwrap();
        let changes:Vec<_>=d.descendants().filter(|n|n.has_tag_name("Change")).collect();
        assert_eq!(changes.len(),2);
        assert_eq!(child_text(changes[0],"Action"),Some("DELETE"));
        assert_eq!(child_text(changes[1],"Action"),Some("CREATE"));
        for (i,n) in changes.iter().enumerate(){
            let set=child(*n,"ResourceRecordSet").unwrap();let (_,typ,value,ttl,_,_)=parse_rrset(set).unwrap();
            assert_eq!((typ.as_str(),value.as_str(),ttl),("A",if i==0{"192.0.2.1"}else{"192.0.2.2"},120));
        }
        for additional in ["<SetIdentifier>primary</SetIdentifier>","<Weight>100</Weight>","<HealthCheckId>example</HealthCheckId>","<AliasTarget/>","<Failover>PRIMARY</Failover>"]{
            let xml=ROUTE53_SIMPLE.replace("<TTL>",&format!("{additional}<TTL>"));
            assert!(route53_observed(&c,&xml,String::new()).is_err(),"{additional}");
        }
        let xml=ROUTE53_SIMPLE.replace("</ResourceRecord></ResourceRecords>","</ResourceRecord><ResourceRecord><Value>192.0.2.3</Value></ResourceRecord></ResourceRecords>");
        assert!(route53_observed(&c,&xml,String::new()).is_err());
        assert!(route53_payload(&c,"2001:db8::1",&old).is_err());
    }
    #[test]
    fn all_dns_types_and_apex_records(){
        for (provider,base) in [(Provider::Dnspod,pod()),(Provider::AlibabaDns,ali())]{
            let mut c=cfg(provider);c.domain="example.com".into();
            for (typ,first,second) in [("AAAA","2001:db8::1","2001:db8::2"),("CNAME","primary.example.net.","backup.example.net")]{
                let mut row=base.clone();row[if provider==Provider::Dnspod{"Name"}else{"RR"}]=json!("@");row["Type"]=json!(typ);row["Value"]=json!(first);
                for (i,o) in c.origins.iter_mut().enumerate(){o.target=if i==0{canonical_target(first)}else if i==1{second.to_owned()}else if typ=="AAAA"{"2001:db8::3".into()}else{"third.example.net".into()};}
                let old=observed_row(&c,&[row],String::new()).unwrap();
                assert_eq!(old.target,canonical_target(first));
                if provider==Provider::Dnspod{assert_eq!(dnspod_params(&c,second,&old).unwrap()["FieldList"][0]["Value"],second);}
                else{assert_eq!(alidns_params(&c,second,&old).unwrap()["Value"],second);}
            }
        }
        let mut c=cfg(Provider::Route53);c.zone_id="Z123".into();c.record_id="CNAME".into();
        for (i,o) in c.origins.iter_mut().enumerate(){o.target=format!("origin{i}.example.net");}
        let xml=ROUTE53_SIMPLE.replace("<Type>A</Type>","<Type>CNAME</Type>").replace("192.0.2.1","origin0.example.net.");
        let old=route53_observed(&c,&xml,String::new()).unwrap();
        let body=route53_payload(&c,"origin1.example.net",&old).unwrap();
        assert!(body.contains("<Value>origin0.example.net.</Value>")&&body.contains("<Value>origin1.example.net.</Value>"));
    }
    #[test]
    fn route53_public_zone_and_cursor(){
        let xml="<HostedZone><Id>/hostedzone/Z123</Id><Name>example.com.</Name><Config><PrivateZone>false</PrivateZone></Config></HostedZone>";
        let doc=Document::parse(xml).unwrap();
        assert_eq!(public_zone(doc.root_element()),Some(("Z123".into(),"example.com".into())));
        let private=xml.replace("false","true");let doc=Document::parse(&private).unwrap();
        assert!(public_zone(doc.root_element()).is_none());
        let xml="<ListResourceRecordSetsResponse><IsTruncated>true</IsTruncated><NextRecordName>www.example.com.</NextRecordName><NextRecordType>AAAA</NextRecordType><NextRecordIdentifier>geo:1</NextRecordIdentifier></ListResourceRecordSetsResponse>";
        let doc=Document::parse(xml).unwrap();
        let cursor=route53_next(doc.root_element(),false).unwrap().unwrap();
        let params=route53_cursor(&cursor,false).unwrap();
        assert_eq!(params["name"],"www.example.com.");
        assert_eq!(params["type"],"AAAA");
        assert_eq!(params["identifier"],"geo:1");
        assert!(route53_cursor(&cursor,true).is_err());
    }
}
