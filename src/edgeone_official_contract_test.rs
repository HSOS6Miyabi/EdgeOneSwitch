// These tests invoke actual provider calls, without deriving the loopback contract
// from provider implementation. See tests/EDGEONE_OFFICIAL_CONTRACT.md.
use crate::model::{Config, Credentials, OriginMode, Provider};
use crate::providers;
use reqwest::Client;
use serde_json::Value;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const ZONE: &str = "zone-docfixture123";
const DOMAIN: &str = "front.fixture.example";
const BLUE: &str = "origin-6c506535-6a23-4d04-82d8-e22f76322f27";
const GREEN: &str = "origin-467bff1a-6192-4d1a-8799-e34ecd81a497";
const PRIMARY: &str = "192.0.2.20";
const SECONDARY: &str = "2001:db8::20";
const GREEN_ORIGIN: &str = "backup-origin.fixture.example";

struct Mock {
    child: Child,
    base: String,
}
impl Mock {
    fn start(case: &str) -> Self {
        Self::start_script("edgeone_contract_mock.py", &[case])
    }
    fn start_script(name: &str, args: &[&str]) -> Self {
        let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests").join(name);
        let mut child = Command::new("python3")
            .arg("-B").arg(script).args(args).stdout(Stdio::piped())
            .spawn().expect("launch loopback EdgeOne contract fixture");
        let mut first = String::new();
        BufReader::new(child.stdout.take().expect("fixture registration pipe"))
            .read_line(&mut first).expect("read fixture port");
        if let Ok(port) = first.trim().parse::<u16>() {
            return Self {child, base: format!("http://127.0.0.1:{port}")};
        }
        let _ = child.kill();
        let _ = child.wait();
        panic!("fixture did not publish a valid local port");
    }
    async fn state(&self, client: &Client) -> Value {
        client.get(format!("{}/__fixture_state", self.base))
            .send().await.unwrap().error_for_status().unwrap().json().await.unwrap()
    }
}
impl Drop for Mock {
    fn drop(&mut self) {
        let _=self.child.kill();
        let _=self.child.wait();
    }
}
fn setup(case: &str) -> (Mock, Client, Config, Credentials) {
    setup_fixture(case, Mock::start(case))
}
fn setup_fixture(case: &str, mock: Mock) -> (Mock, Client, Config, Credentials) {
    let client = Client::builder().no_proxy().timeout(Duration::from_secs(5)).build().unwrap();
    let credentials = Credentials{access_id:"fixture_access_id".into(),secret_key:"fixture_secret_0123456789".into()};
    let mut config = crate::tests::config();
    config.provider = Provider::Edgeone;
    config.zone_id = ZONE.into();
    config.domain = DOMAIN.into();
    config.origins.truncate(2);
    config.origins[0].target=PRIMARY.into();
    config.origins[1].target=SECONDARY.into();
    if matches!(case, "switch" | "switch_zero") {
        config.origin_mode=OriginMode::GroupSwitch;
        for (index,(group_id,targets)) in [(BLUE,&[PRIMARY,SECONDARY][..]),(GREEN,&[GREEN_ORIGIN][..])].into_iter().enumerate() {
            let group=&mut config.origins[index];
            let member_template=group.clone();
            group.target=group_id.into();
            group.members=targets.iter().map(|target| {
                let mut member=member_template.clone();
                member.id=crate::model::id();
                member.target=(*target).into();
                member
            }).collect();
        }
    } else if case!="direct" {
        config.origin_mode=OriginMode::GroupMembers;
        config.origin_group_id=BLUE.into();
    }
    (mock,client,config,credentials)
}

#[tokio::test]
async fn official_edgeone_group_weights_move_to_ipv6_and_read_back() {
    let (mock,client,config,creds)=setup("members");
    providers::with_test_provider_endpoint(mock.base.clone(), async {
        let before=providers::read(&client,&config,&creds).await.expect("documented group read");
        assert_eq!(before.target,PRIMARY);
        let req=providers::write(&client,&config,&creds,SECONDARY,&before).await
            .expect("documented group replacement");
        assert!(!req.is_empty());
        let after=providers::read(&client,&config,&creds).await.expect("reread weighted origin");
        assert_eq!(after.target,SECONDARY);
    }).await;
    let state=mock.state(&client).await;
    assert_eq!(state["writes"],1);
    assert!(state["errors"].as_array().unwrap().is_empty(),"{state}");
    assert_eq!(state["group"]["HostHeader"],"source.fixture.example");
    assert_eq!(state["domain"]["IPv6Status"],"on");
    assert_eq!(state["group"]["Records"].as_array().unwrap().len(),2);
}

#[tokio::test]
async fn official_edgeone_domain_switch_does_not_touch_ingress_or_ports() {
    for (case,before,target,wants) in [("direct",PRIMARY,SECONDARY,"IP_DOMAIN"),("switch",BLUE,GREEN,"ORIGIN_GROUP")] {
        let (mock,client,config,creds)=setup(case);
        providers::with_test_provider_endpoint(mock.base.clone(), async {
            let observed=providers::read(&client,&config,&creds).await.expect("documented domain read");
            assert_eq!(observed.target,before);
            providers::write(&client,&config,&creds,target,&observed).await.expect("documented OriginInfo update");
            let actual=providers::read(&client,&config,&creds).await.expect("confirm by domain reread");
            assert_eq!(actual.target,target);
        }).await;
        let state=mock.state(&client).await;
        assert_eq!(state["writes"],1);
        assert!(state["errors"].as_array().unwrap().is_empty(),"{state}");
        assert_eq!(state["domain"]["OriginDetail"]["OriginType"],wants);
        assert_eq!(state["domain"]["OriginDetail"]["Origin"],target);
        assert_eq!(state["domain"]["OriginProtocol"],"HTTPS");
        assert_eq!(state["domain"]["HttpsOriginPort"],443);
        assert_eq!(state["domain"]["IPv6Status"],"on");
        assert_eq!(state["group"]["Records"][0]["Weight"],100);
    }
}

#[tokio::test]
async fn official_edgeone_denial_and_stale_read_are_not_successful_convergence() {
    for case in ["denied","stale"] {
        let (mock,client,config,creds)=setup(case);
        providers::with_test_provider_endpoint(mock.base.clone(), async {
            let before=providers::read(&client,&config,&creds).await.expect("documented group read");
            assert_eq!(before.target, PRIMARY);
            let submission=providers::write(&client,&config,&creds,SECONDARY,&before).await;
            if case=="denied" { assert!(submission.is_err(),"cloud denies deployment"); }
            else { assert!(submission.is_ok(),"cloud acknowledges without applied state"); }
            let observed=providers::read(&client,&config,&creds).await.expect("independent read after acknowledgement");
            assert_eq!(observed.target,PRIMARY);
        }).await;
        let state=mock.state(&client).await;
        if case=="denied" {
            assert_eq!(state["writes"],0);
            assert_eq!(state["errors"][0]["code"],"OperationDenied.AccelerationDomainStatusNotInOnline");
        } else {
            assert_eq!(state["writes"],1);
            assert!(state["errors"].as_array().unwrap().is_empty());
        }
        assert_eq!(state["group"]["Records"][0]["Weight"],100);
    }
}

#[tokio::test]
async fn official_edgeone_rejects_unsafe_group_states_without_a_write() {
    for (case, expected) in [
        ("unreferenced","仅由本站加速域名直接引用"),
        ("shared","仅由本站加速域名直接引用"),
        ("switch_zero","零权重成员"),
    ] {
        let (mock,client,config,creds)=setup(case);
        providers::with_test_provider_endpoint(mock.base.clone(), async {
            match providers::read(&client,&config,&creds).await {
                Ok(observed) => panic!("{case}: unsafe group accepted: {}", observed.target),
                Err(error) => assert!(error.to_string().contains(expected),"{case}: {error}"),
            }
        }).await;
        let state=mock.state(&client).await;
        assert_eq!(state["writes"],0);
        assert!(state["errors"].as_array().unwrap().is_empty(),"{state}");
        assert_eq!(state["calls"],serde_json::json!(["DescribeAccelerationDomains","DescribeOriginGroup"]));
    }
}

#[tokio::test]
async fn official_edgeone_origin_families_are_independent_of_ingress() {
    for mode in ["direct", "members"] {
        for (initial, start, target) in [
            ("ipv4", PRIMARY, SECONDARY),
            ("ipv6", SECONDARY, PRIMARY),
        ] {
            for ingress in ["off", "on"] {
                let case = format!("{mode} {initial} ingress={ingress}");
                let (mock, client, config, creds) = setup_fixture(
                    mode,
                    Mock::start_script("edgeone_family_state.py", &[mode, initial, ingress]),
                );
                let initial_state = mock.state(&client).await;
                assert_eq!(initial_state["domain"]["IPv6Status"], ingress, "{case}");
                providers::with_test_provider_endpoint(mock.base.clone(), async {
                    let before = providers::read(&client, &config, &creds).await
                        .unwrap_or_else(|e| panic!("{case}: initial read: {e}"));
                    assert_eq!(before.target, start, "{case}");
                    providers::write(&client, &config, &creds, target, &before).await
                        .unwrap_or_else(|e| panic!("{case}: write: {e}"));
                    let after = providers::read(&client, &config, &creds).await
                        .unwrap_or_else(|e| panic!("{case}: readback: {e}"));
                    assert_eq!(after.target, target, "{case}");
                }).await;

                let state = mock.state(&client).await;
                for key in ["IPv6Status", "OriginProtocol", "HttpsOriginPort", "HttpOriginPort"] {
                    assert_eq!(state["domain"][key], initial_state["domain"][key], "{case}: {key}");
                }
                assert_eq!(state["writes"], 1, "{case}");
                assert!(state["errors"].as_array().unwrap().is_empty(), "{case}: {state}");
                if mode == "members" {
                    assert_eq!(state["domain"]["OriginDetail"], initial_state["domain"]["OriginDetail"], "{case}");
                    assert_eq!(state["group"]["HostHeader"], initial_state["group"]["HostHeader"], "{case}");
                    let records = state["group"]["Records"].as_array().unwrap();
                    assert_eq!(records.len(), 2, "{case}");
                    for before in initial_state["group"]["Records"].as_array().unwrap() {
                        let addr = before["Record"].as_str().unwrap();
                        let record = records.iter().find(|record| record["Record"] == addr).unwrap();
                        assert_eq!(record["RecordId"], before["RecordId"], "{case}: {addr}");
                        assert_eq!(record["Weight"], if addr == target { 100 } else { 0 }, "{case}: {addr}");
                    }
                } else {
                    assert_eq!(state["domain"]["OriginDetail"]["Origin"], target, "{case}");
                    assert_eq!(state["group"], initial_state["group"], "{case}");
                }
            }
        }
    }
}
