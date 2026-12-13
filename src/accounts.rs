use crate::{App,Api,ApiError,csrf,session_id,token,hash_password_with_permit,model::now};
use argon2::{Argon2,password_hash::{PasswordHash,PasswordVerifier}};
use axum::{extract::State,http::{HeaderMap,HeaderValue,StatusCode},response::{IntoResponse,Response},Json};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

const ADMIN:&str="admin";
const MAX_USERS:i64=256;
fn error(status:StatusCode,message:&str)->ApiError{ApiError(status,message.into())}
fn default_username()->String{ADMIN.into()}
fn username(raw:&str)->Result<String,ApiError>{
    let name=raw.trim().to_ascii_lowercase();
    if !(3..=32).contains(&name.len())||!name.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'-'){
        return Err(error(StatusCode::BAD_REQUEST,"用户名须为 3–32 个字母、数字、下划线或连字符"));
    }
    Ok(name)
}
pub async fn auth(a:&App,h:&HeaderMap)->Result<String,ApiError>{
    let t=now();let mut sessions=a.sessions.lock().await;
    sessions.retain(|_,(_,expires)|*expires>t);
    session_id(h).and_then(|id|sessions.get(id)).map(|(user,_)|user.clone()).ok_or_else(||error(StatusCode::UNAUTHORIZED,"请先登录"))
}
pub async fn require_admin(a:&App,h:&HeaderMap)->Result<(),ApiError>{
    if auth(a,h).await?!=ADMIN{return Err(error(StatusCode::FORBIDDEN,"需要管理员权限"))}
    Ok(())
}
pub fn session_cookie(id:&str,age:i64)->HeaderValue{
    let secure=if std::env::var("ORIGINPILOT_SECURE_COOKIE").as_deref()==Ok("1"){"; Secure"}else{""};
    HeaderValue::from_str(&format!("op_session={id}; Path=/; HttpOnly; SameSite=Strict; Max-Age={age}{secure}")).expect("valid session cookie")
}
pub async fn cookie(a:&App,user:&str)->Response{
    let id=token();let mut sessions=a.sessions.lock().await;
    sessions.retain(|_,(_,expires)|*expires>now());
    let mut own:Vec<_>=sessions.iter().filter(|(_, (name,_))|name==user).map(|(id,(_,expires))|(id.clone(),*expires)).collect();
    own.sort_by_key(|(_,expires)|*expires);
    let remove=own.len().saturating_sub(15);
    for (id,_) in own.into_iter().take(remove){sessions.remove(&id);}
    sessions.insert(id.clone(),(user.to_owned(),now()+86400));
    let mut response=Json(json!({"ok":true,"username":user,"is_admin":user==ADMIN})).into_response();
    response.headers_mut().insert("set-cookie",session_cookie(&id,86400));
    response
}
pub async fn registration_enabled(a:&App)->Result<bool,ApiError>{
    let enabled:i64=sqlx::query_scalar("SELECT registration_enabled FROM account_settings WHERE id=1").fetch_one(&a.bootstrap).await?;
    Ok(enabled!=0)
}
#[derive(Deserialize)]
pub struct Login{#[serde(default="default_username")]username:String,password:String}
async fn stored_hash(a:&App,user:&str)->Result<Option<String>,ApiError>{
    if user==ADMIN{Ok(Some(a.password.read().await.clone()))}else{
        Ok(sqlx::query_scalar("SELECT password_hash FROM accounts WHERE username=?").bind(user).fetch_optional(&a.bootstrap).await?)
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
    let _guard=account_guard(&a)?;
    let hash=stored_hash(&a,&name).await?;
    rate_limit(&a,if hash.is_some(){&name}else{"@unknown"}).await?;
    let exists=hash.is_some();
    let hash=match hash{Some(hash)=>hash,None=>a.password.read().await.clone()};
    if !verify_password(&a,i.password,hash).await?||!exists{return Err(error(StatusCode::UNAUTHORIZED,"用户名或密码错误"))}
    a.login_attempts.lock().await.remove(&name);
    Ok(cookie(&a,&name).await)
}
#[derive(Deserialize)]
pub struct NewAccount{username:String,password:String}
async fn insert_account(a:&App,i:NewAccount,public:bool)->Result<String,ApiError>{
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
    let permit=a.password_permits.clone().try_acquire_owned().map_err(|_|error(StatusCode::TOO_MANY_REQUESTS,"密码处理请求过多，请稍后重试"))?;
    let hash=hash_password_with_permit(i.password,Some(permit)).await?;
    sqlx::query("INSERT INTO accounts(username,password_hash) VALUES(?,?)").bind(&name).bind(hash).execute(&a.bootstrap).await?;
    Ok(name)
}
pub async fn register(State(a):State<Arc<App>>,h:HeaderMap,Json(i):Json<NewAccount>)->Result<Response,ApiError>{
    csrf(&h)?;let _guard=account_guard(&a)?;let name=insert_account(&a,i,true).await?;Ok(cookie(&a,&name).await)
}
pub async fn create(State(a):State<Arc<App>>,h:HeaderMap,Json(i):Json<NewAccount>)->Api{
    csrf(&h)?;require_admin(&a,&h).await?;let _guard=account_guard(&a)?;let name=insert_account(&a,i,false).await?;
    Ok(Json(json!({"username":name})))
}
pub async fn list(State(a):State<Arc<App>>,h:HeaderMap)->Api{
    require_admin(&a,&h).await?;
    let names:Vec<String>=sqlx::query_scalar("SELECT username FROM accounts ORDER BY username").fetch_all(&a.bootstrap).await?;
    Ok(Json(json!({"registration_enabled":registration_enabled(&a).await?,"users":names})))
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
pub async fn change_password(State(a):State<Arc<App>>,h:HeaderMap,Json(i):Json<PasswordChange>)->Api{
    csrf(&h)?;let user=auth(&a,&h).await?;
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
    a.sessions.lock().await.retain(|_,(name,_)|name!=&user);
    a.login_attempts.lock().await.remove(&user);
    Ok(Json(json!({"ok":true})))
}
