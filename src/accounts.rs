use crate::{App,Api,ApiError,csrf,session_id,token,hash_password_with_permit,model::now};
use argon2::{Argon2,password_hash::{PasswordHash,PasswordVerifier}};
use axum::{extract::{Path,State},http::{HeaderMap,HeaderValue,StatusCode},response::{IntoResponse,Response},Json};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest,Sha256};
use std::{collections::HashSet,sync::Arc,time::Duration};
use tokio::sync::{OwnedRwLockReadGuard,OwnedRwLockWriteGuard};
use sqlx::Row;

const ADMIN:&str="admin";
const MAX_USERS:i64=256;
const MAX_SESSIONS_PER_USER:i64=16;
const SESSION_SECONDS:i64=24*60*60;
const REMEMBER_SECONDS:i64=30*SESSION_SECONDS;
fn error(status:StatusCode,message:&str)->ApiError{ApiError(status,message.into())}
fn default_username()->String{ADMIN.into()}
fn username(raw:&str)->Result<String,ApiError>{
    let name=raw.trim().to_ascii_lowercase();
    if !(3..=32).contains(&name.len())||!name.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'-'){
        return Err(error(StatusCode::BAD_REQUEST,"用户名须为 3–32 个字母、数字、下划线或连字符"));
    }
    Ok(name)
}
fn session_digest(id:&str)->Option<[u8;32]> {
    if id.len()!=64||!id.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return None}
    Some(Sha256::digest(id.as_bytes()).into())
}
async fn session_user(a:&App,h:&HeaderMap)->Result<String,ApiError>{
    let digest=session_id(h).and_then(session_digest).ok_or_else(||error(StatusCode::UNAUTHORIZED,"请先登录"))?;
    sqlx::query_scalar("SELECT username FROM auth_sessions WHERE token_digest=? AND expires_at>?")
        .bind(digest.as_slice()).bind(now()).fetch_optional(&a.bootstrap).await?
        .ok_or_else(||error(StatusCode::UNAUTHORIZED,"请先登录"))
}
pub async fn is_active(a:&App,user:&str)->Result<bool,sqlx::Error>{
    if user==ADMIN{return Ok(true)}
    if !crate::features::enabled("accounts"){return Ok(false)}
    let enabled:Option<i64>=sqlx::query_scalar("SELECT enabled FROM accounts WHERE username=?").bind(user).fetch_optional(&a.bootstrap).await?;
    Ok(enabled==Some(1))
}
pub async fn active_users(a:&App)->Result<HashSet<String>,sqlx::Error>{
    if !crate::features::enabled("accounts"){return Ok(HashSet::from([ADMIN.to_owned()]));}
    let mut names:HashSet<String>=sqlx::query_scalar::<_,String>("SELECT username FROM accounts WHERE enabled=1").fetch_all(&a.bootstrap).await?.into_iter().collect();
    names.insert(ADMIN.into());
    Ok(names)
}
pub async fn auth(a:&App,h:&HeaderMap)->Result<String,ApiError>{
    let user=session_user(a,h).await?;
    if !is_active(a,&user).await?{return Err(error(StatusCode::UNAUTHORIZED,"请先登录"))}
    Ok(user)
}
async fn read_gate(a:&App,user:&str)->Result<OwnedRwLockReadGuard<()>,ApiError>{
    a.account_gate(user).await.try_read_owned().map_err(|_|error(StatusCode::CONFLICT,"账户正在处理管理操作，请稍后重试"))
}
pub async fn authorize(a:&App,h:&HeaderMap)->Result<(String,OwnedRwLockReadGuard<()>),ApiError>{
    let user=session_user(a,h).await?;
    let guard=read_gate(a,&user).await?;
    if auth(a,h).await?!=user{return Err(error(StatusCode::UNAUTHORIZED,"请先登录"))}
    Ok((user,guard))
}
async fn clear_login_attempts(a:&App,user:&str){
    a.login_attempts.lock().await.remove(user);
}
async fn target_gate(a:&App,raw:&str)->Result<(String,OwnedRwLockWriteGuard<()>),ApiError>{
    let user=username(raw)?;
    if user==ADMIN{return Err(error(StatusCode::FORBIDDEN,"管理员账户受保护，请通过账户设置修改管理员密码"))}
    let guard=tokio::time::timeout(Duration::from_secs(90),a.account_gate(&user).await.write_owned()).await.map_err(|_|error(StatusCode::CONFLICT,"账户仍有任务正在执行，请稍后重试"))?;
    Ok((user,guard))
}
async fn target_state(a:&App,user:&str)->Result<bool,ApiError>{
    let enabled:Option<i64>=sqlx::query_scalar("SELECT enabled FROM accounts WHERE username=?").bind(user).fetch_optional(&a.bootstrap).await?;
    enabled.map(|v|v==1).ok_or_else(||error(StatusCode::NOT_FOUND,"用户不存在"))
}
pub async fn require_admin(a:&App,h:&HeaderMap)->Result<(),ApiError>{
    if auth(a,h).await?!=ADMIN{return Err(error(StatusCode::FORBIDDEN,"需要管理员权限"))}
    Ok(())
}
fn session_cookie(id:&str,age:Option<i64>)->HeaderValue{
    let secure=if std::env::var("ORIGINPILOT_SECURE_COOKIE").as_deref()==Ok("1"){"; Secure"}else{""};
    let age=age.map(|seconds|format!("; Max-Age={seconds}")).unwrap_or_default();
    HeaderValue::from_str(&format!("op_session={id}; Path=/; HttpOnly; SameSite=Strict{age}{secure}")).expect("valid session cookie")
}
fn cleared_session()->Response {
    let mut response=Json(json!({"ok":true})).into_response();
    response.headers_mut().insert("set-cookie",session_cookie("",Some(0)));
    response
}
pub async fn logout(State(a):State<Arc<App>>,h:HeaderMap)->Result<Response,ApiError>{
    csrf(&h)?;
    if let Some(digest)=session_id(&h).and_then(session_digest){
        sqlx::query("DELETE FROM auth_sessions WHERE token_digest=?").bind(digest.as_slice()).execute(&a.bootstrap).await?;
    }
    Ok(cleared_session())
}
pub async fn cookie(a:&App,h:&HeaderMap,user:&str,verified_hash:&str,remember:bool)->Result<Response,ApiError>{
    let id=token();
    let digest=session_digest(&id).expect("generated session token");
    let ttl=if remember{REMEMBER_SECONDS}else{SESSION_SECONDS};
    let mut tx=a.bootstrap.begin().await?;
    // Acquire the write lock before checking the concurrently valid credential,
    // so a scoped invalidation and a token issue cannot leave a stale session.
    let time=now();
    sqlx::query("DELETE FROM auth_sessions WHERE expires_at<=?").bind(time).execute(&mut *tx).await?;
    let inserted=if user==ADMIN{
        sqlx::query("INSERT INTO auth_sessions(token_digest,username,expires_at) SELECT ?,'admin',? FROM installation WHERE id=1 AND password_hash=?")
            .bind(digest.as_slice()).bind(time+ttl).bind(verified_hash).execute(&mut *tx).await?
    }else{
        sqlx::query("INSERT INTO auth_sessions(token_digest,username,expires_at) SELECT ?,username,? FROM accounts WHERE username=? AND password_hash=? AND enabled=1")
            .bind(digest.as_slice()).bind(time+ttl).bind(user).bind(verified_hash).execute(&mut *tx).await?
    };
    if inserted.rows_affected()!=1{return Err(error(StatusCode::UNAUTHORIZED,"请重新登录"))}
    if let Some(old)=session_id(h).and_then(session_digest){
        sqlx::query("DELETE FROM auth_sessions WHERE token_digest=?").bind(old.as_slice()).execute(&mut *tx).await?;
    }
    sqlx::query("DELETE FROM auth_sessions WHERE id IN (SELECT id FROM auth_sessions WHERE username=? ORDER BY id DESC LIMIT -1 OFFSET ?)")
        .bind(user).bind(MAX_SESSIONS_PER_USER).execute(&mut *tx).await?;
    tx.commit().await?;
    let mut response=Json(json!({"ok":true,"username":user,"is_admin":user==ADMIN})).into_response();
    response.headers_mut().insert("set-cookie",session_cookie(&id,remember.then_some(ttl)));
    Ok(response)
}
pub async fn registration_enabled(a:&App)->Result<bool,ApiError>{
    if !crate::features::enabled("accounts")||!crate::features::enabled("registration"){return Ok(false)}
    let enabled:i64=sqlx::query_scalar("SELECT registration_enabled FROM account_settings WHERE id=1").fetch_one(&a.bootstrap).await?;
    Ok(enabled!=0)
}
#[derive(Deserialize)]
pub struct Login{#[serde(default="default_username")]username:String,password:String,#[serde(default)]remember:bool}
async fn stored_hash(a:&App,user:&str)->Result<Option<String>,ApiError>{
    if user==ADMIN{Ok(sqlx::query_scalar("SELECT password_hash FROM installation WHERE id=1").fetch_optional(&a.bootstrap).await?)}else{
        if !crate::features::enabled("accounts"){return Ok(None)}
        Ok(sqlx::query_scalar("SELECT password_hash FROM accounts WHERE username=? AND enabled=1").bind(user).fetch_optional(&a.bootstrap).await?)
    }
}
async fn verify_password(a:&App,password:String,hash:String)->Result<bool,ApiError>{
    if password.len()>256{return Ok(false)}
    let permit=a.password_permits.clone().try_acquire_owned().map_err(|_|error(StatusCode::TOO_MANY_REQUESTS,"密码处理请求过多，请稍后重试"))?;
    let result=tokio::task::spawn_blocking(move||{let _permit=permit;PasswordHash::new(&hash).is_ok_and(|h|Argon2::default().verify_password(password.as_bytes(),&h).is_ok())}).await;
    result.map_err(|_|error(StatusCode::INTERNAL_SERVER_ERROR,"密码验证失败"))
}
async fn rate_limit(a:&App,key:&str)->Result<(),ApiError>{
    let t=now();let mut attempts=a.login_attempts.lock().await;
    attempts.retain(|_,(start,_)|t.saturating_sub(*start)<60);
    let entry=attempts.entry(key.to_owned()).or_insert((t,0));
    if entry.1>=10{return Err(error(StatusCode::TOO_MANY_REQUESTS,"登录尝试过多，请稍后重试"))}
    entry.1+=1;Ok(())
}
fn account_guard(a:&App)->Result<tokio::sync::MutexGuard<'_,()>,ApiError>{
    a.account_lock.try_lock().map_err(|_|error(StatusCode::TOO_MANY_REQUESTS,"账户操作繁忙，请稍后重试"))
}
pub async fn login(State(a):State<Arc<App>>,h:HeaderMap,Json(i):Json<Login>)->Result<Response,ApiError>{
    csrf(&h)?;a.database().await?;let name=username(&i.username)?;
    let _gate=read_gate(&a,&name).await?;
    let _guard=account_guard(&a)?;
    let hash=stored_hash(&a,&name).await?;
    rate_limit(&a,if hash.is_some(){&name}else{"@unknown"}).await?;
    let exists=hash.is_some();
    let hash=match hash{Some(hash)=>hash,None=>a.password.read().await.clone()};
    if !verify_password(&a,i.password,hash.clone()).await?||!exists{return Err(error(StatusCode::UNAUTHORIZED,"用户名或密码错误"))}
    clear_login_attempts(&a,&name).await;
    cookie(&a,&h,&name,&hash,i.remember).await
}
#[derive(Deserialize)]
pub struct NewAccount{username:String,password:String}
async fn insert_account(a:&App,i:NewAccount,public:bool)->Result<(String,String),ApiError>{
    a.database().await?;
    if public{
        if !registration_enabled(a).await?{return Err(error(StatusCode::FORBIDDEN,"用户注册已关闭"))}
        let mut attempts=a.registration_attempts.lock().await;
        let t=now();if t.saturating_sub(attempts.0)>=60{*attempts=(t,0);}
        if attempts.1>=10{return Err(error(StatusCode::TOO_MANY_REQUESTS,"注册尝试过多，请稍后重试"))}
        attempts.1+=1;
    }
    let name=username(&i.username)?;
    if name==ADMIN{return Err(error(StatusCode::CONFLICT,"用户名已存在"))}
    let count:i64=sqlx::query_scalar("SELECT COUNT(*) FROM accounts").fetch_one(&a.bootstrap).await?;
    if count>=MAX_USERS{return Err(error(StatusCode::CONFLICT,"账户数量已达到上限"))}
    let exists:i64=sqlx::query_scalar("SELECT COUNT(*) FROM accounts WHERE username=?").bind(&name).fetch_one(&a.bootstrap).await?;
    if exists!=0{return Err(error(StatusCode::CONFLICT,"用户名已存在"))}
    let retired:i64=sqlx::query_scalar("SELECT COUNT(*) FROM retired_accounts WHERE username=?").bind(&name).fetch_one(&a.bootstrap).await?;
    if retired!=0{return Err(error(StatusCode::CONFLICT,"该用户名已永久注销，请使用其他用户名"))}
    let permit=a.password_permits.clone().try_acquire_owned().map_err(|_|error(StatusCode::TOO_MANY_REQUESTS,"密码处理请求过多，请稍后重试"))?;
    let hash=hash_password_with_permit(i.password,Some(permit)).await?;
    sqlx::query("INSERT INTO accounts(username,password_hash) VALUES(?,?)").bind(&name).bind(&hash).execute(&a.bootstrap).await?;
    Ok((name,hash))
}
pub async fn register(State(a):State<Arc<App>>,h:HeaderMap,Json(i):Json<NewAccount>)->Result<Response,ApiError>{
    csrf(&h)?;let _guard=account_guard(&a)?;let (name,hash)=insert_account(&a,i,true).await?;cookie(&a,&h,&name,&hash,false).await
}
pub async fn create(State(a):State<Arc<App>>,h:HeaderMap,Json(i):Json<NewAccount>)->Api{
    csrf(&h)?;require_admin(&a,&h).await?;let _guard=account_guard(&a)?;let (name,_)=insert_account(&a,i,false).await?;
    Ok(Json(json!({"username":name})))
}
pub async fn list(State(a):State<Arc<App>>,h:HeaderMap)->Api{
    require_admin(&a,&h).await?;
    let counts=a.database().await?.account_site_counts().await?;
    let rows=sqlx::query("SELECT username,enabled FROM accounts ORDER BY username").fetch_all(&a.bootstrap).await?;
    let mut names=Vec::with_capacity(rows.len());
    let mut accounts=vec![json!({"username":ADMIN,"role":"admin","enabled":true,"site_count":counts.get(ADMIN).copied().unwrap_or(0)})];
    for row in rows{
        let name:String=row.try_get("username")?;
        let enabled:i64=row.try_get("enabled")?;
        accounts.push(json!({"username":name,"role":"user","enabled":enabled==1,"site_count":counts.get(&name).copied().unwrap_or(0)}));
        names.push(name);
    }
    Ok(Json(json!({"registration_enabled":registration_enabled(&a).await?,"users":names,"accounts":accounts,"max_users":MAX_USERS})))
}
#[derive(Deserialize)]
pub struct EnableAccount{enabled:bool}
pub async fn set_enabled(State(a):State<Arc<App>>,h:HeaderMap,Path(raw):Path<String>,Json(i):Json<EnableAccount>)->Api{
    csrf(&h)?;require_admin(&a,&h).await?;
    let (user,_gate)=target_gate(&a,&raw).await?;
    let _guard=account_guard(&a)?;
    require_admin(&a,&h).await?;
    let enabled=target_state(&a,&user).await?;
    if enabled!=i.enabled{
        if i.enabled{
            a.database().await?.reset_owned_runtime(&user).await?;
        }
        sqlx::query("UPDATE accounts SET enabled=? WHERE username=?").bind(i64::from(i.enabled)).bind(&user).execute(&a.bootstrap).await?;
        clear_login_attempts(&a,&user).await;
    }
    Ok(Json(json!({"username":user,"enabled":i.enabled})))
}
#[derive(Deserialize)]
pub struct ResetPassword{new_password:String}
pub async fn reset_password(State(a):State<Arc<App>>,h:HeaderMap,Path(raw):Path<String>,Json(i):Json<ResetPassword>)->Api{
    csrf(&h)?;require_admin(&a,&h).await?;
    let (user,_gate)=target_gate(&a,&raw).await?;
    let _guard=account_guard(&a)?;
    require_admin(&a,&h).await?;
    target_state(&a,&user).await?;
    let permit=a.password_permits.clone().try_acquire_owned().map_err(|_|error(StatusCode::TOO_MANY_REQUESTS,"密码处理请求过多，请稍后重试"))?;
    let hash=hash_password_with_permit(i.new_password,Some(permit)).await?;
    sqlx::query("UPDATE accounts SET password_hash=? WHERE username=?").bind(hash).bind(&user).execute(&a.bootstrap).await?;
    clear_login_attempts(&a,&user).await;
    Ok(Json(json!({"ok":true})))
}
pub async fn delete_account(State(a):State<Arc<App>>,h:HeaderMap,Path(raw):Path<String>)->Api{
    csrf(&h)?;require_admin(&a,&h).await?;
    let (user,_gate)=target_gate(&a,&raw).await?;
    let _guard=account_guard(&a)?;
    require_admin(&a,&h).await?;
    target_state(&a,&user).await?;
    let db=a.database().await?;
    // Disable before touching the monitor database. A failed deletion leaves a
    // disabled account that can be retried without assigning its sites to others.
    sqlx::query("UPDATE accounts SET enabled=0 WHERE username=?").bind(&user).execute(&a.bootstrap).await?;
    clear_login_attempts(&a,&user).await;
    let removed=db.delete_owned(&user).await?;
    let mut tx=a.bootstrap.begin().await?;
    sqlx::query("INSERT INTO retired_accounts(username) VALUES(?)").bind(&user).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM accounts WHERE username=?").bind(&user).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(Json(json!({"ok":true,"deleted_sites":removed})))
}
#[derive(Deserialize)]
pub struct Registration{enabled:bool}
pub async fn set_registration(State(a):State<Arc<App>>,h:HeaderMap,Json(i):Json<Registration>)->Api{
    csrf(&h)?;require_admin(&a,&h).await?;
    let _guard=account_guard(&a)?;
    sqlx::query("UPDATE account_settings SET registration_enabled=? WHERE id=1").bind(i64::from(i.enabled)).execute(&a.bootstrap).await?;
    Ok(Json(json!({"enabled":i.enabled})))
}
#[derive(Deserialize)]
pub struct PasswordChange{current_password:String,new_password:String}
pub async fn change_password(State(a):State<Arc<App>>,h:HeaderMap,Json(i):Json<PasswordChange>)->Result<Response,ApiError>{
    csrf(&h)?;let (user,_gate)=authorize(&a,&h).await?;
    let _guard=account_guard(&a)?;
    let hash=stored_hash(&a,&user).await?.ok_or_else(||error(StatusCode::UNAUTHORIZED,"请先登录"))?;
    rate_limit(&a,&user).await?;
    if !verify_password(&a,i.current_password,hash).await?{return Err(error(StatusCode::UNAUTHORIZED,"当前密码错误"))}
    let permit=a.password_permits.clone().try_acquire_owned().map_err(|_|error(StatusCode::TOO_MANY_REQUESTS,"密码处理请求过多，请稍后重试"))?;
    let hash=hash_password_with_permit(i.new_password,Some(permit)).await?;
    if user==ADMIN{
        sqlx::query("UPDATE installation SET password_hash=? WHERE id=1").bind(&hash).execute(&a.bootstrap).await?;
        *a.password.write().await=hash;
    }else{
        sqlx::query("UPDATE accounts SET password_hash=? WHERE username=?").bind(hash).bind(&user).execute(&a.bootstrap).await?;
    }
    clear_login_attempts(&a,&user).await;
    Ok(cleared_session())
}
