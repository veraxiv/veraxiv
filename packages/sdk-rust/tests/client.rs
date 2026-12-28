use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    sync::atomic::AtomicBool,
    thread,
    time::{Duration, SystemTime},
};
use veraxiv_sdk::{Client, ExternalExecutionInput};

fn fixture_state() -> String {
    include_str!("fixtures/action-state-proposed.json").to_owned()
}
fn postgres_fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/postgres-normalization.json")).unwrap()
}
#[test]
fn postgres_normalization_exact_http_input_and_digest() {
    let fixture=postgres_fixture();let expected=fixture["request"].clone();let response=fixture["response"].to_string();
    let (endpoint,worker)=server(1,move|_,line,body,stream|{
        assert_eq!(line,"POST /v1/actions/normalize/postgres-destructive-sql HTTP/1.1");
        assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(),expected);reply(stream,200,&response,"");
    });
    let result=client(&endpoint).normalize_postgres(serde_json::from_value(fixture["request"].clone()).unwrap()).unwrap();
    assert_eq!(serde_json::to_value(result).unwrap(),fixture["response"]["proposal"]);worker.join().unwrap();
}
#[test]
fn postgres_normalization_invalid_utf8_size_empty_sql_and_refs_before_credentials() {
    use std::sync::{Arc,atomic::{AtomicUsize,Ordering}};
    let calls=Arc::new(AtomicUsize::new(0));let seen=calls.clone();
    let client=Client::new("http://127.0.0.1:1",move||{seen.fetch_add(1,Ordering::SeqCst);Ok("test-secret".into())},Duration::from_secs(1),3).unwrap();
    for sql in ["".to_owned(),"界".repeat(6000)] {let mut fixture=postgres_fixture()["request"].clone();fixture["native_request"]["sql"]=json!(sql);assert!(client.normalize_postgres(serde_json::from_value(fixture).unwrap()).is_err());}
    let mut fixture=postgres_fixture()["request"].clone();fixture["delegation_chain"][0]["digest"]=json!("unbound");assert!(client.normalize_postgres(serde_json::from_value(fixture).unwrap()).is_err());
    assert_eq!(calls.load(Ordering::SeqCst),0);
}
#[test]
fn postgres_normalization_every_submitted_binding_substitution_refuses() {
    for field in ["request_digest","idempotency_key","delegation_chain","task_refs","artifact_refs","context_refs"]{
        let fixture=postgres_fixture();let mut response=fixture["response"].clone();
        if field=="request_digest"{response["proposal"]["parameters"][field]=json!(format!("sha256:{}","b".repeat(64)));}
        else if field=="idempotency_key"{response["proposal"][field]=json!("changed-key");}
        else{response["proposal"][field]=json!([{"id":"changed-ref","digest":format!("sha256:{}","a".repeat(64))}]);}
        let (endpoint,worker)=server(1,move|_,_,_,stream|reply(stream,200,&response.to_string(),""));
        assert!(client(&endpoint).normalize_postgres(serde_json::from_value(fixture["request"].clone()).unwrap()).is_err(),"{field}");worker.join().unwrap();
    }
}
#[test]
fn postgres_normalization_malformed_duplicate_and_authority_response_refuses() {
    for raw in ["not-json".to_owned(),"{\"schema_version\":\"1.0\",\"proposal\":{},\"proposal\":{}}".to_owned(),{
        let mut response=postgres_fixture()["response"].clone();response["authority"]=json!("ALLOW");response.to_string()
    }]{
        let (endpoint,worker)=server(1,move|_,_,_,stream|reply(stream,200,&raw,""));
        assert!(client(&endpoint).normalize_postgres(serde_json::from_value(postgres_fixture()["request"].clone()).unwrap()).is_err());worker.join().unwrap();
    }
}
#[test]
fn postgres_normalization_post_unavailability_does_not_retry() {
    let (endpoint,worker)=server(1,move|_,_,_,stream|reply(stream,503,"{\"error\":\"unavailable\"}",""));
    assert!(client(&endpoint).normalize_postgres(serde_json::from_value(postgres_fixture()["request"].clone()).unwrap()).is_err());worker.join().unwrap();
}
fn read_request(stream: TcpStream) -> (String, Vec<u8>) {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let request_line = line.trim().to_owned();
    let mut length = 0usize;
    loop {
        line.clear();
        reader.read_line(&mut line).unwrap();
        if line == "\r\n" || line.is_empty() {
            break;
        }
        if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            length = value.trim().parse().unwrap();
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    (request_line, body)
}

fn server<F>(count: usize, handler: F) -> (String, thread::JoinHandle<()>)
where
    F: Fn(usize, String, Vec<u8>, &mut TcpStream) + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let worker = thread::spawn(move || {
        for index in 0..count {
            let (mut stream, _) = listener.accept().unwrap();
            let (line, body) = read_request(stream.try_clone().unwrap());
            handler(index, line, body, &mut stream);
        }
    });
    (endpoint, worker)
}

fn reply(stream: &mut TcpStream, status: u16, body: &str, extra: &str) {
    write!(stream, "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n{body}", body.len()).unwrap();
    stream.flush().unwrap();
}

fn client(endpoint: &str) -> Client {
    Client::new(
        endpoint,
        || Ok("test-secret".into()),
        Duration::from_secs(2),
        3,
    )
    .unwrap()
}

fn task_result(body: &[u8], action: &str) -> Value {
    let input: Value = serde_json::from_slice(body).unwrap();
    let digest = veraxiv_crypto::raw_digest(
        &veraxiv_crypto::canonicalize_value(&input["document"]).unwrap(),
    );
    let binding = json!({"action_id":action,"task_id":input["task_id"],"digest":digest});
    json!({"content_digest":digest,"evidence_id":format!("task-ref-{}",&veraxiv_crypto::raw_digest(&veraxiv_crypto::canonicalize_value(&binding).unwrap())[7..]),"trust_class":"agent_asserted"})
}
#[test]
fn task_reference_posts_exact_document_and_binds_native_jcs_digest() {
    let (endpoint, worker) = server(1, move |_, line, body, stream| {
        assert_eq!(line, "POST /v1/actions/action-1/task-reference HTTP/1.1");
        let input: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            input,
            json!({"schema_version":"1.0","task_id":"task-1","document":{"purpose":"日本語","checked":true}})
        );
        reply(stream, 200, &task_result(&body, "action-1").to_string(), "");
    });
    let result = client(&endpoint)
        .register_task_reference(
            "action-1",
            "task-1",
            &json!({"purpose":"日本語","checked":true}),
        )
        .unwrap();
    assert_eq!(
        result.content_digest,
        veraxiv_crypto::raw_digest("{\"checked\":true,\"purpose\":\"日本語\"}".as_bytes())
    );
    assert_eq!(result.trust_class, "agent_asserted");
    worker.join().unwrap();
}
#[test]
fn task_reference_invalid_input_never_invokes_credentials() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let callback = Arc::clone(&calls);
    let c = Client::new(
        "http://127.0.0.1:9",
        move || {
            callback.fetch_add(1, Ordering::SeqCst);
            Ok("test-secret".into())
        },
        Duration::from_secs(1),
        3,
    )
    .unwrap();
    for document in [json!([]), Value::Null, json!({"text":"x".repeat(32769)})] {
        assert_eq!(
            c.register_task_reference("action-1", "task-1", &document)
                .unwrap_err()
                .code,
            "REQUEST_SCHEMA_INVALID"
        );
    }
    assert!(
        c.register_task_reference("../action", "task-1", &json!({}))
            .is_err()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}
#[test]
fn task_reference_wrong_content_digest_is_refused() {
    let (endpoint, worker) = server(1, move |_, _, body, stream| {
        let mut result = task_result(&body, "action-1");
        result["content_digest"] = json!(format!("sha256:{}", "f".repeat(64)));
        reply(stream, 200, &result.to_string(), "");
    });
    assert_eq!(
        client(&endpoint)
            .register_task_reference("action-1", "task-1", &json!({"checked":true}))
            .unwrap_err()
            .code,
        "RESPONSE_BINDING_INVALID"
    );
    worker.join().unwrap();
}
#[test]
fn task_reference_other_action_binding_is_refused() {
    let (endpoint, worker) = server(1, move |_, _, body, stream| {
        reply(
            stream,
            200,
            &task_result(&body, "other-action").to_string(),
            "",
        );
    });
    assert_eq!(
        client(&endpoint)
            .register_task_reference("action-1", "task-1", &json!({"checked":true}))
            .unwrap_err()
            .code,
        "RESPONSE_BINDING_INVALID"
    );
    worker.join().unwrap();
}
#[test]
fn task_reference_trust_upgrade_extra_and_duplicate_fields_are_refused() {
    let (endpoint, worker) = server(3, move |index, _, body, stream| {
        let mut result = task_result(&body, "action-1");
        if index == 0 {
            result["trust_class"] = json!("third_party_signed");
        }
        if index == 1 {
            result["allow"] = json!(true);
        }
        let mut raw = result.to_string();
        if index == 2 {
            raw = raw.replace(
                "\"trust_class\":\"agent_asserted\"",
                "\"trust_class\":\"agent_asserted\",\"trust_class\":\"agent_asserted\"",
            );
        }
        reply(stream, 200, &raw, "");
    });
    let c = client(&endpoint);
    for _ in 0..3 {
        assert_eq!(
            c.register_task_reference("action-1", "task-1", &json!({"checked":true}))
                .unwrap_err()
                .code,
            "RESPONSE_SCHEMA_INVALID"
        );
    }
    worker.join().unwrap();
}
#[test]
fn task_reference_lost_response_is_not_replayed_or_reported_registered() {
    let (endpoint, worker) = server(1, move |_, _, _, stream| {
        stream.shutdown(std::net::Shutdown::Both).unwrap();
    });
    assert_eq!(
        client(&endpoint)
            .register_task_reference("action-1", "task-1", &json!({"checked":true}))
            .unwrap_err()
            .code,
        "TRANSPORT_ERROR"
    );
    worker.join().unwrap();
}

#[test]
fn validates_action_state_from_shared_fixture() {
    let state = fixture_state();
    let (endpoint, worker) = server(1, move |_, line, _, stream| {
        assert_eq!(line, "GET /v1/actions/action-1 HTTP/1.1");
        reply(stream, 200, &state, "");
    });
    let state = client(&endpoint).get_action("action-1").unwrap();
    assert_eq!(state.action_id, "action-1");
    worker.join().unwrap();
}

#[test]
fn reads_event_page_with_cursor_and_limit() {
    let response = r#"{"schema_version":"1.0","events":[{"schema_version":"1.0","tenant_id":"tenant-a","event_id":"event:2","action_id":"action-1","action_version":2,"event_type":"action.proposed","occurred_at":"2026-10-08T00:00:00.000Z","refs":[]}],"next_cursor":"event:3"}"#;
    let response = response.to_owned();
    let (endpoint, worker) = server(1, move |_, line, _, stream| {
        assert_eq!(
            line,
            "GET /v1/actions/action-1/events?cursor=event:2&limit=25 HTTP/1.1"
        );
        reply(stream, 200, &response, "");
    });
    let events = client(&endpoint)
        .get_events("action-1", Some("event:2"), Some(25))
        .unwrap();
    assert_eq!(events.events[0].event_id, "event:2");
    assert_eq!(events.next_cursor.as_deref(), Some("event:3"));
    worker.join().unwrap();
}

#[test]
fn event_query_rejects_invalid_cursor_and_limit_before_network() {
    let (endpoint, worker) = server(0, move |_, _, _, _| {
        panic!("invalid event query reached server")
    });
    let client = client(&endpoint);
    assert_eq!(
        client
            .get_events("action-1", Some("bad cursor"), Some(10))
            .unwrap_err()
            .code,
        "IDENTIFIER_INVALID"
    );
    assert_eq!(
        client
            .get_events("action-1", None, Some(101))
            .unwrap_err()
            .code,
        "QUERY_INVALID"
    );
    worker.join().unwrap();
}

#[test]
fn rejects_unknown_response_properties() {
    let state = fixture_state();
    let value: Value = serde_json::from_str(&state).unwrap();
    let mut object = value.as_object().unwrap().clone();
    object.insert("allow".into(), json!(true));
    let raw = serde_json::to_string(&object).unwrap();
    let (endpoint, worker) = server(1, move |_, _, _, stream| reply(stream, 200, &raw, ""));
    let error = client(&endpoint).get_action("action-1").unwrap_err();
    assert_eq!(error.code, "RESPONSE_SCHEMA_INVALID");
    worker.join().unwrap();
}

#[test]
fn rejects_invalid_proposal_before_network_dispatch() {
    let (endpoint, worker) = server(0, move |_, _, _, _| {
        panic!("invalid request reached server")
    });
    let error = client(&endpoint).get_action("../invalid").unwrap_err();
    assert_eq!(error.code, "IDENTIFIER_INVALID");
    worker.join().unwrap();
}

#[test]
fn only_read_503_is_retried_and_retry_after_is_observed() {
    let state = fixture_state();
    let (endpoint, worker) = server(2, move |index, _, _, stream| {
        if index == 0 {
            reply(stream, 503, "{}", "Retry-After: 0\r\n");
        } else {
            reply(stream, 200, &state, "");
        }
    });
    assert_eq!(
        client(&endpoint).get_action("action-1").unwrap().action_id,
        "action-1"
    );
    worker.join().unwrap();
}

#[test]
fn approval_polling_returns_disposition_without_authorizing_action() {
    let mut pending: Value = serde_json::from_str(&fixture_state()).unwrap();
    pending["authorization"] = json!("REQUIRE_APPROVAL");
    pending["approval_status"] = json!("WAITING_APPROVAL");
    let mut approved = pending.clone();
    approved["approval_status"] = json!("APPROVED");
    let responses = [pending.to_string(), approved.to_string()];
    let (endpoint, worker) = server(2, move |index, _, _, stream| {
        reply(stream, 200, &responses[index], "");
    });
    let result = client(&endpoint)
        .wait_for_approval("action-1", SystemTime::now() + Duration::from_secs(2), None)
        .unwrap();
    assert_eq!(result.approval_status.as_deref(), Some("APPROVED"));
    assert_eq!(result.authorization, "REQUIRE_APPROVAL");
    worker.join().unwrap();
}

#[test]
fn post_with_ambiguous_outcome_is_sent_once() {
    let (endpoint, worker) = server(1, move |_, _, _, _stream| {
        // Drop the accepted connection without an HTTP response after seeing the POST body.
    });
    let result = client(&endpoint).execute_managed("action-1", "execute-1");
    assert!(result.is_err());
    worker.join().unwrap();
}

#[test]
fn forces_sdk_gated_external_execution_and_no_target_callback() {
    let state = fixture_state();
    let response = format!(
        "{{\"schema_version\":\"1.0\",\"action_id\":\"action-1\",\"operation_id\":\"op-1\",\"state\":{state}}}"
    );
    let (endpoint, worker) = server(1, move |_, line, body, stream| {
        assert_eq!(line, "POST /v1/actions/action-1/execution HTTP/1.1");
        let request: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(request["assurance"], "SDK_GATED");
        reply(stream, 201, &response, "");
    });
    let input = ExternalExecutionInput {
        idempotency_key: "external-1".into(),
        result: "UNKNOWN".into(),
        evidence_refs: vec![],
    };
    client(&endpoint)
        .record_execution("action-1", input)
        .unwrap();
    worker.join().unwrap();
}

#[test]
fn redacts_bearer_from_server_error_and_checks_endpoint_scheme() {
    let (endpoint, worker) = server(1, move |_, _, _, stream| {
        reply(
            stream,
            403,
            r#"{"error":{"code":"FORBIDDEN","message":"test-secret leaked","request_id":"req-1","retryable":false}}"#,
            "",
        );
    });
    let error = client(&endpoint).get_action("action-1").unwrap_err();
    assert_eq!(error.request_id.as_deref(), Some("req-1"));
    assert!(!error.message.contains("test-secret"));
    worker.join().unwrap();
    assert!(
        Client::new(
            "http://example.invalid",
            || Ok("token".into()),
            Duration::from_secs(1),
            1
        )
        .is_err()
    );
}

#[test]
fn wait_checks_deadline_and_cancellation_without_claiming_side_effect_state() {
    let (endpoint, worker) = server(0, move |_, _, _, _| panic!("cancelled wait made a request"));
    let cancel = AtomicBool::new(true);
    let result = client(&endpoint).wait_for_outcome(
        "action-1",
        SystemTime::now() + Duration::from_secs(1),
        Some(&cancel),
    );
    assert_eq!(result.unwrap_err().code, "ABORTED");
    worker.join().unwrap();
}

fn traversal_event(id: &str) -> Value {
    json!({"schema_version":"1.0","tenant_id":"tenant-a","event_id":id,"action_id":"action-1","action_version":1,"event_type":"action.proposed","occurred_at":"2026-10-15T00:00:00.000Z","refs":[]})
}
fn traversal_page(events: Vec<Value>, cursor: Option<&str>) -> Value {
    let mut page = json!({"schema_version":"1.0","events":events});
    if let Some(cursor) = cursor { page["next_cursor"] = json!(cursor); }
    page
}
#[test]
fn event_traversal_follows_cursor_with_fresh_original_credentials() {
    use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};
    let (endpoint, worker) = server(2, move |number, line, _, stream| {
        assert!(line.starts_with("GET /v1/actions/action-1/events?"));
        if number == 1 { assert!(line.contains("cursor=cursor-2")); }
        let page = if number == 0 { traversal_page(vec![traversal_event("e1")],Some("cursor-2")) }
            else { traversal_page(vec![traversal_event("e2")],None) };
        reply(stream,200,&page.to_string(),"");
    });
    let calls = Arc::new(AtomicUsize::new(0)); let captured = calls.clone();
    let client = Client::new(&endpoint,move || { captured.fetch_add(1,Ordering::SeqCst); Ok("original-credential".into()) },Duration::from_secs(1),1).unwrap();
    let mut ids = Vec::new();
    client.visit_events("action-1",None,1,2,None,|event| { ids.push(event.event_id); Ok(()) }).unwrap();
    assert_eq!(ids,vec!["e1","e2"]); assert_eq!(calls.load(Ordering::SeqCst),2);
    worker.join().unwrap();
}
#[test]
fn event_traversal_invalid_bounds_and_initial_cancellation_precede_credentials() {
    use std::sync::{Arc, atomic::{AtomicUsize, AtomicBool, Ordering}};
    let calls = Arc::new(AtomicUsize::new(0)); let captured = calls.clone();
    let client = Client::new("http://127.0.0.1:1",move || { captured.fetch_add(1,Ordering::SeqCst); Ok("secret".into()) },Duration::from_secs(1),1).unwrap();
    for (limit,pages) in [(0,1),(101,1),(1,0),(1,101)] { assert_eq!(client.visit_events("action-1",None,limit,pages,None,|_|Ok(())).unwrap_err().code,"QUERY_INVALID"); }
    assert!(client.visit_events("action-1",Some("private?selector"),1,1,None,|_|Ok(())).is_err());
    assert_eq!(client.visit_events("action-1",None,1,1,Some(&AtomicBool::new(true)),|_|Ok(())).unwrap_err().code,"WAIT_ABORTED");
    assert_eq!(calls.load(Ordering::SeqCst),0);
}
#[test]
fn event_traversal_rejects_entire_foreign_duplicate_empty_or_oversized_page() {
    let mut foreign = traversal_event("e1"); foreign["action_id"] = json!("foreign-action");
    let mut mixed = traversal_event("e2"); mixed["tenant_id"] = json!("foreign-tenant");
    for (index,page) in [traversal_page(vec![foreign],None),traversal_page(vec![traversal_event("e1"),mixed],None),traversal_page(vec![traversal_event("e1"),traversal_event("e1")],None),traversal_page(vec![],Some("cursor-2")),traversal_page(vec![traversal_event("e1"),traversal_event("e2")],None)].into_iter().enumerate() {
        let (endpoint,worker) = server(1,move |_,_,_,stream|reply(stream,200,&page.to_string(),""));
        let mut visited = 0;
        let error = client(&endpoint).visit_events("action-1",None,if index==4 {1}else{2},2,None,|_|{visited+=1;Ok(())}).unwrap_err();
        assert_eq!(error.code,"EVENT_PAGE_INVALID"); assert_eq!(visited,0); worker.join().unwrap();
    }
}
#[test]
fn event_traversal_refuses_cross_page_tenant_duplicate_or_cursor_cycle() {
    let mut foreign = traversal_event("e2"); foreign["tenant_id"] = json!("foreign-tenant");
    for second in [traversal_page(vec![foreign],None),traversal_page(vec![traversal_event("e1")],None),traversal_page(vec![traversal_event("e2")],Some("cursor-2"))] {
        let (endpoint,worker) = server(2,move |number,_,_,stream| {
            let page = if number == 0 { traversal_page(vec![traversal_event("e1")],Some("cursor-2")) } else { second.clone() };
            reply(stream,200,&page.to_string(),"");
        });
        let mut visited = 0;
        let error = client(&endpoint).visit_events("action-1",None,1,3,None,|_|{visited+=1;Ok(())}).unwrap_err();
        assert_eq!(error.code,"EVENT_PAGE_INVALID"); assert_eq!(visited,1); worker.join().unwrap();
    }
}
#[test]
fn event_traversal_callback_cancellation_and_budget_stop_without_prefetch() {
    use std::sync::atomic::{AtomicBool,Ordering};
    for mode in ["callback","cancel","budget"] {
        let (endpoint,worker) = server(1,move |_,_,_,stream|reply(stream,200,&traversal_page(vec![traversal_event("e1")],Some("cursor-2")).to_string(),""));
        let cancel = AtomicBool::new(false); let mut visited = 0;
        let sentinel = veraxiv_sdk::ClientError {code:"VISITOR_STOP".into(),message:"private visitor stop".into(),request_id:None,status:None,retryable:false};
        let error = client(&endpoint).visit_events("action-1",None,1,1,Some(&cancel),|_| {
            visited+=1;
            if mode=="callback" { return Err(sentinel.clone()); }
            if mode=="cancel" { cancel.store(true,Ordering::SeqCst); }
            Ok(())
        }).unwrap_err();
        assert_eq!(visited,1);
        match mode { "callback" => assert_eq!(error,sentinel), "cancel" => assert_eq!(error.code,"WAIT_ABORTED"), _ => assert_eq!(error.code,"EVENT_PAGE_LIMIT") }
        worker.join().unwrap();
    }
}

fn application_secret_fixture() -> Value {serde_json::from_str(include_str!("fixtures/application-secret-normalization.json")).unwrap()}
#[test]
fn application_secret_normalization_exact_route_and_owned_input() {
    let fixture=application_secret_fixture();
    let expected=fixture["request"].clone();let response=fixture["response"].to_string();
    let (endpoint,worker)=server(1,move|_,line,body,stream|{
        assert_eq!(line,"POST /v1/actions/normalize/native-application-secret-read HTTP/1.1");
        assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(),expected);
        reply(stream,200,&response,"");
    });
    let input=serde_json::from_value(fixture["request"].clone()).unwrap();
    let result=client(&endpoint).normalize_application_secret(input).unwrap();
    assert_eq!(veraxiv_crypto::canonicalize_value(&serde_json::to_value(result).unwrap()).unwrap(),veraxiv_crypto::canonicalize_value(&fixture["response"]["proposal"]).unwrap());
    worker.join().unwrap();
}
#[test]
fn application_secret_normalization_invalid_digest_before_credentials() {
    use std::sync::{Arc,atomic::{AtomicUsize,Ordering}};
    let calls=Arc::new(AtomicUsize::new(0));let observed=calls.clone();
    let client=Client::new("http://127.0.0.1:1",move||{observed.fetch_add(1,Ordering::SeqCst);Ok("test-secret".into())},Duration::from_secs(1),3).unwrap();
    let mut input=application_secret_fixture()["request"].clone();input["native_request"]["purpose"]=json!("");
    assert_eq!(client.normalize_application_secret(serde_json::from_value(input).unwrap()).unwrap_err().code,"REQUEST_SCHEMA_INVALID");
    assert_eq!(calls.load(Ordering::SeqCst),0);
}
#[test]
fn application_secret_normalization_changed_image_and_each_reference_refuse() {
    for field in ["purpose","delegation_chain","task_refs","artifact_refs","context_refs","idempotency_key"] {
        let fixture=application_secret_fixture();let mut response=fixture["response"].clone();
        if field=="purpose" {response["proposal"]["parameters"][field]=json!(format!("sha256:{}","c".repeat(64)));}
        else if field=="idempotency_key" {response["proposal"][field]=json!("other-proposal");}
        else {response["proposal"][field]=json!([{"id":"other-ref","digest":format!("sha256:{}","c".repeat(64))}]);}
        let (endpoint,worker)=server(1,move|_,_,_,stream|reply(stream,200,&response.to_string(),""));
        assert_eq!(client(&endpoint).normalize_application_secret(serde_json::from_value(fixture["request"].clone()).unwrap()).unwrap_err().code,"NORMALIZATION_BINDING_MISMATCH");
        worker.join().unwrap();
    }
}
#[test]
fn application_secret_normalization_duplicate_wrapper_refuses() {
    let (endpoint,worker)=server(1,move|_,_,_,stream|reply(stream,200,r#"{"schema_version":"1.0","schema_version":"1.0","proposal":{}}"#,""));
    assert_eq!(client(&endpoint).normalize_application_secret(serde_json::from_value(application_secret_fixture()["request"].clone()).unwrap()).unwrap_err().code,"RESPONSE_SCHEMA_INVALID");
    worker.join().unwrap();
}
#[test]
fn application_secret_normalization_unavailable_post_never_retries() {
    let (endpoint,worker)=server(1,move|_,_,_,stream|reply(stream,503,r#"{"error":{"code":"UNAVAILABLE","message":"temporary","request_id":"request-1","retryable":true}}"#,""));
    let failure=client(&endpoint).normalize_application_secret(serde_json::from_value(application_secret_fixture()["request"].clone()).unwrap()).unwrap_err();
    assert_eq!(failure.status,Some(503));worker.join().unwrap();
}
