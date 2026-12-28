//! Authoritative primary-only transactions. No positive cache participates.
use veraxiv_crypto::signing::ScopedSigner;
use crate::{
    Error, Result, active, digest, instant, integer, narrows, now, scope::Scope, text, time,
    validate,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use postgres::{Row, Transaction};
use serde_json::{Value, json};
use std::collections::HashSet;
use veraxiv_crypto::TrustedKey;
use veraxiv_identity::store::{
    AuthenticatedContext, CurrentIdentity, IdentityStore, Operator, fresh_id,
};
#[path="human_grant_store.rs"]
mod human_grant_store;

/// Server-owned configuration, never selected from a grant/request body.
#[derive(Clone)]
pub struct Authority {
    tenant: String,
    organization: String,
    profile: String,
    uncertainty_ms: u64,
    tolerance_ms: u64,
    p256_enabled: bool,
}
impl Authority {
    pub fn new(
        tenant: String,
        organization: String,
        profile: String,
        uncertainty_ms: u64,
        tolerance_ms: u64,
    ) -> Result<Self> {
        for id in [&tenant, &organization, &profile] {
            if id.is_empty()
                || id.len() > 128
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
            {
                return Err(Error::Configuration);
            }
        }
        if uncertainty_ms > tolerance_ms || tolerance_ms > 60_000 {
            return Err(Error::Clock);
        }
        Ok(Self {
            tenant,
            organization,
            profile,
            uncertainty_ms,
            tolerance_ms,
            p256_enabled: false,
        })
    }
    /// Explicit server/operator algorithm selection; never derived from grant bodies.
    pub fn with_p256(mut self, enabled: bool) -> Self { self.p256_enabled=enabled; self }
    fn clock(&self) -> Result<DateTime<Utc>> {
        if self.uncertainty_ms > self.tolerance_ms {
            return Err(Error::Clock);
        }
        Ok(now())
    }
    fn clock_window(&self,actor:Option<&CurrentIdentity<'_>>)->Result<(DateTime<Utc>,DateTime<Utc>)> {
        if self.uncertainty_ms>self.tolerance_ms {return Err(Error::Clock);}
        if let Some(actor)=actor {
            let (lower,upper)=actor.clock().bounds().map_err(|_|Error::Clock)?;
            if actor.managed_operation().is_some() && upper.signed_duration_since(lower).num_milliseconds()>self.tolerance_ms as i64 {return Err(Error::Clock);}
            Ok((lower,upper))
        } else {let now=self.clock()?;Ok((now,now))}
    }
    fn node_current(&self,node:&Node,actor:Option<&CurrentIdentity<'_>>,capacity:bool)->Result<()> {
        let (lower,upper)=self.clock_window(actor)?;
        node.current(lower,capacity)?;
        node.current(upper,capacity)
    }
    fn lock(&self, tx: &mut Transaction<'_>) -> Result<()> {
        tx.query_one(
            "SELECT set_config('veraxiv.tenant_id',$1,true)",
            &[&self.tenant],
        )?;
        tx.query_one("SELECT set_config('veraxiv.delegation_contract_version','2.0',true)",&[])?;
        tx.query_opt(
            "SELECT * FROM vrx_delegation.lock_trust($1,$2)",
            &[&self.tenant, &self.profile],
        )?;
        Ok(())
    }
    fn actor(&self, id: &CurrentIdentity<'_>) -> Result<()> {
        if id.tenant() != self.tenant || id.organization() != self.organization {
            return Err(Error::Missing);
        }
        Ok(())
    }
    fn trust(&self, tx: &mut Transaction<'_>) -> Result<Trust> {self.trust_current(tx,None)}
    fn trust_current(&self, tx: &mut Transaction<'_>,actor:Option<&CurrentIdentity<'_>>) -> Result<Trust> {
        let row = tx
            .query_opt(
                "SELECT * FROM vrx_delegation.trust WHERE tenant_id=$1 AND profile_id=$2",
                &[&self.tenant, &self.profile],
            )?
            .ok_or(Error::Signature)?;
        let expiry: i64 = row.get("fresh_until");
        if self.clock_window(actor)?.1.timestamp_millis() >= expiry {
            return Err(Error::Expired);
        }
        let history = parse_stored(row.get("history"))?;
        let keys = keys_with_p256(&history, &self.tenant, self.p256_enabled)?;
        Ok(Trust {
            revision: row.get("revision"),
            digest: row.get("key_digest"),
            keys,
            expiry,
        })
    }
    fn generation(&self, tx: &mut Transaction<'_>) -> Result<i64> {
        Ok(tx
            .query_opt(
                "SELECT generation FROM vrx_delegation.authority WHERE tenant_id=$1",
                &[&self.tenant],
            )?
            .map_or(1, |r| r.get(0)))
    }
    fn bump(&self, tx: &mut Transaction<'_>) -> Result<i64> {
        Ok(tx
            .query_one("SELECT vrx_delegation.bump($1)", &[&self.tenant])?
            .get(0))
    }
    fn principal(&self, tx: &mut Transaction<'_>, id: &str) -> Result<()> {
        let row=tx.query_opt("SELECT p.principal_type FROM vrx_identity.principals p JOIN vrx_identity.organizations g USING(tenant_id,organization_id) WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.principal_id=$3 AND p.status='active' AND g.status='active'",&[&self.tenant,&self.organization,&id])?.ok_or(Error::Revoked)?;
        if row.get::<_, &str>(0) == "agent" {
            // Persistent agent, owner and organization stay current independently
            // of the leaf's workload binding/run checked by T02.
            tx.query_opt("SELECT a.agent_id FROM vrx_identity.agent_principal_links l JOIN vrx_identity.agents a USING(tenant_id,organization_id,agent_id) JOIN vrx_identity.principals o ON o.tenant_id=a.tenant_id AND o.organization_id=a.organization_id AND o.principal_id=a.owner_principal_id JOIN vrx_identity.organizations g ON g.tenant_id=l.tenant_id AND g.organization_id=l.organization_id WHERE l.tenant_id=$1 AND l.principal_id=$2 AND a.status='active' AND o.status='active' AND g.status='active'",&[&self.tenant,&id])?.ok_or(Error::Revoked)?;
        }
        Ok(())
    }
    fn node(&self, tx: &mut Transaction<'_>, kind: &str, id: &str) -> Result<Node> {
        let table = table(kind)?;
        let row = tx
            .query_opt(
                &format!("SELECT * FROM vrx_delegation.{table} WHERE tenant_id=$1 AND id=$2"),
                &[&self.tenant, &id],
            )?
            .ok_or(Error::Missing)?;
        if row.get::<_, &str>("organization_id") != self.organization {
            return Err(Error::Missing);
        }
        let payload = parse_stored(row.get("payload"))?;
        let node = Node {
            id: id.into(),
            kind: kind.into(),
            payload,
            digest: row.get("digest"),
            version: row.get("version"),
            revoked: row.get::<_, &str>("status") != "active",
            charged: if kind == "ceiling" {
                0
            } else {
                row.get("charged")
            },
            reserved: if kind == "ceiling" {
                0
            } else {
                row.get("reserved")
            },
            cap: if kind == "ceiling" { 0 } else { row.get("cap") },
            issuing_binding: if kind == "grant" {
                row.get("issuing_binding")
            } else {
                None
            },
            issuer_expiry_ms: i64::MAX,
            envelope: if kind == "grant" {
                Some(parse_stored(row.get("envelope"))?)
            } else {
                None
            },
        };
        // Recompute immutable digests and reject even owner-level corruption.
        let schema = match kind {
            "root" => "delegation-root-authority",
            "ceiling" => "delegation-agent-ceiling",
            _ => "delegation-grant",
        };
        validate(schema, &node.payload)?;
        if digest(schema, &node.payload)? != node.digest {
            return Err(Error::Signature);
        }
        if kind != "ceiling"
            && Scope::parse(&node.payload["scope"])?.cap(integer(&node.payload, "max_uses")?)?
                != node.cap
        {
            return Err(Error::Scope);
        }
        if kind == "grant" {
            let ancestry = &node.payload["ancestry"];
            let (p, r) = (
                row.get::<_, Option<String>>("parent_id"),
                row.get::<_, Option<String>>("root_id"),
            );
            if (ancestry["type"] == "parent"
                && (p.as_deref() != ancestry["grant"]["id"].as_str()
                    || r.is_some()
                    || row.get::<_, Option<String>>("parent_digest").as_deref()
                        != ancestry["grant"]["digest"].as_str()))
                || (ancestry["type"] == "root"
                    && (r.as_deref() != ancestry["root_authority"]["id"].as_str()
                        || p.is_some()
                        || row.get::<_, Option<String>>("root_digest").as_deref()
                            != ancestry["root_authority"]["digest"].as_str()))
            {
                return Err(Error::Scope);
            }
        }
        Ok(node)
    }
    fn chain(
        &self,
        tx: &mut Transaction<'_>,
        leaf: &str,
        trust: &Trust,
        check_capacity: bool,
    ) -> Result<Vec<Node>> {self.chain_current(tx,leaf,trust,check_capacity,None)}
    fn chain_current(&self,tx:&mut Transaction<'_>,leaf:&str,trust:&Trust,check_capacity:bool,actor:Option<&CurrentIdentity<'_>>)->Result<Vec<Node>> {
        let mut nodes = Vec::new();
        let mut next = leaf.to_owned();
        let mut seen = HashSet::new();
        let mut aggregate = 0;
        loop {
            if nodes.len() >= 32 || !seen.insert(next.clone()) {
                return Err(Error::Depth);
            }
            let mut node = self.node(tx, "grant", &next)?;
            if let Some(binding) = &node.issuing_binding {
                let row=tx.query_opt("SELECT least(b.expires_at,i.expires_at)*1000 FROM vrx_identity.workload_bindings b JOIN vrx_identity.agent_instances i USING(tenant_id,organization_id,agent_id,principal_id,instance_id) WHERE b.tenant_id=$1 AND b.binding_id=$2 AND b.principal_id=$3 AND b.organization_id=$4 AND b.status='active' AND i.status='active'",&[&self.tenant,&binding,&text(&node.payload,"issuer_principal_id")?,&self.organization])?.ok_or(Error::Revoked)?;
                node.issuer_expiry_ms = row.get(0);
            }
            aggregate += node
                .envelope
                .as_ref()
                .ok_or(Error::Signature)?
                .to_string()
                .len();
            if aggregate > 1_048_576 {
                return Err(Error::Malformed);
            }
            self.node_current(&node,actor,check_capacity)?;
            self.verify_current(&node.envelope.clone().ok_or(Error::Signature)?, trust,actor)?;
            self.principal(tx, text(&node.payload, "issuer_principal_id")?)?;
            self.principal(tx, text(&node.payload, "subject_principal_id")?)?;
            let ancestry = node.payload["ancestry"].clone();
            nodes.push(node);
            match text(&ancestry, "type")? {
                "parent" => {
                    next = text(&ancestry["grant"], "id")?.into();
                    let p = self.node(tx, "grant", &next)?;
                    if p.digest != text(&ancestry["grant"], "digest")?
                        || p.payload["subject_principal_id"]
                            != nodes.last().unwrap().payload["issuer_principal_id"]
                    {
                        return Err(Error::Scope);
                    }
                    narrows(&nodes.last().unwrap().payload, &p.payload)?;
                }
                "root" => {
                    let root = self.node(tx, "root", text(&ancestry["root_authority"], "id")?)?;
                    self.node_current(&root,actor,check_capacity)?;
                    self.principal(tx, text(&root.payload, "issuer_principal_id")?)?;
                    if root.digest != text(&ancestry["root_authority"], "digest")?
                        || root.payload["issuer_principal_id"]
                            != nodes.last().unwrap().payload["issuer_principal_id"]
                    {
                        return Err(Error::Scope);
                    }
                    narrows(&nodes.last().unwrap().payload, &root.payload)?;
                    nodes.push(root);
                    nodes.reverse();
                    return Ok(nodes);
                }
                _ => return Err(Error::Malformed),
            }
        }
    }
    fn verify(&self, envelope: &Value, trust: &Trust) -> Result<String> {self.verify_current(envelope,trust,None)}
    fn verify_current(&self, envelope: &Value, trust: &Trust,actor:Option<&CurrentIdentity<'_>>) -> Result<String> {
        let raw = serde_json::to_vec(envelope).map_err(|_| Error::Malformed)?;
        if raw.len() > 65_536 {
            return Err(Error::Malformed);
        }
        let key = trust
            .keys
            .iter()
            .find(|k| {
                envelope["payload"]["key_id"] == k.key_id
                    && envelope["payload"]["issuer"] == k.issuer
            })
            .ok_or(Error::Signature)?;
        let n = self.clock_window(actor)?.1;
        // Compromise is current authority invalidation even for signatures made
        // before the compromise cutoff. Retirement alone preserves old grants.
        if key.entire_history_invalid
            || n >= key.not_after
            || key.invalid_from.is_some_and(|t| n >= t)
        {
            return Err(Error::Signature);
        }
        (if envelope["payload"]["schema_version"]=="2.0"{
            veraxiv_crypto::v2::verify_envelope(&raw,"delegation-grant",&self.tenant,&trust.keys,self.p256_enabled)
        }else{veraxiv_crypto::verify_envelope(&raw,"delegation-grant",&self.tenant,&trust.keys,self.p256_enabled)})
            .map(|f| f.object_digest)
            .map_err(|_| Error::Signature)
    }
    // Audit fields map directly to the closed event contract.
    #[allow(clippy::too_many_arguments)]
    fn event(
        &self,
        tx: &mut Transaction<'_>,
        actor: &str,
        op: &str,
        object: &str,
        version: i64,
        generation: i64,
        action: Option<&str>,
    ) -> Result<String> {
        let id = fresh_id()?;
        let mut value = json!({"schema_version":"1.0","tenant_id":self.tenant,"event_id":id,"principal_id":actor,"operation":op,"object_id":object,"version":version,"delegation_generation":generation,"occurred_at":instant(self.clock()?)});
        if let Some(a) = action {
            value["action_id"] = json!(a);
        }
        validate("delegation-event", &value)?;
        tx.execute(
            "INSERT INTO vrx_delegation.events VALUES($1,$2,$3)",
            &[&self.tenant, &id, &value.to_string()],
        )?;
        tx.execute(
            "INSERT INTO vrx_delegation.outbox VALUES($1,$2)",
            &[&self.tenant, &id],
        )?;
        Ok(id)
    }
    fn old(
        &self,
        tx: &mut Transaction<'_>,
        actor: &str,
        op: &str,
        key: &str,
        d: &str,
    ) -> Result<Option<Value>> {
        let row=tx.query_opt("SELECT digest,result FROM vrx_delegation.idempotency WHERE tenant_id=$1 AND principal_id=$2 AND operation=$3 AND key=$4",&[&self.tenant,&actor,&op,&key])?;
        row.map(|r| {
            if r.get::<_, &str>(0) != d {
                return Err(Error::Conflict);
            }
            parse_stored(r.get(1))
        })
        .transpose()
    }
    fn remember(
        &self,
        tx: &mut Transaction<'_>,
        actor: &str,
        op: &str,
        key: &str,
        d: &str,
        v: &Value,
    ) -> Result<()> {
        tx.execute(
            "INSERT INTO vrx_delegation.idempotency VALUES($1,$2,$3,$4,$5,$6)",
            &[&self.tenant, &actor, &op, &key, &d, &v.to_string()],
        )?;
        Ok(())
    }
    /// Operator capability/ceiling comes only from private server configuration.
    pub fn install(
        &self,
        identity: &mut IdentityStore,
        operator: &Operator,
        request: &Value,
        maximum: &Value,
    ) -> Result<Value> {
        validate("delegation-install-request", request)?;
        let v = &request["object"];
        if v["tenant_id"] != self.tenant || v["organization_id"] != self.organization {
            return Err(Error::Missing);
        }
        let kind = if v.get("authority_id").is_some() {
            "root"
        } else {
            "ceiling"
        };
        let schema = if kind == "root" {
            "delegation-root-authority"
        } else {
            "delegation-agent-ceiling"
        };
        validate("delegation-root-authority", maximum)?;
        if maximum["tenant_id"] != self.tenant
            || maximum["organization_id"] != self.organization
            || !Scope::parse(&v["scope"])?.narrows(&Scope::parse(&maximum["scope"])?)
            || time(v, "not_before")? < time(maximum, "not_before")?
            || time(v, "expires_at")? > time(maximum, "expires_at")?
        {
            return Err(Error::Scope);
        }
        if kind == "root"
            && (integer(v, "max_depth")? > integer(maximum, "max_depth")?
                || integer(v, "max_uses")? > integer(maximum, "max_uses")?
                || (v["allow_redelegation"] == true && maximum["allow_redelegation"] != true)
                || v["issuer_principal_id"] != maximum["issuer_principal_id"])
        {
            return Err(Error::Scope);
        }
        let key = text(request, "idempotency_key")?;
        let d = veraxiv_crypto::raw_digest(
            &veraxiv_crypto::canonicalize_value(request).map_err(|_| Error::Malformed)?,
        );
        identity.with_operator(operator,&self.tenant,|tx|self.lock(tx),|tx,_,actor| {
            if let Some(result)=self.old(tx,actor,"install",key,&d)? {return Ok(result);}
            active(v,self.clock()?)?;
            if v["schema_version"]=="2.0"{tx.query_one("SELECT vrx_delegation.raise_contract_floor($1)",&[&self.tenant])?;}
            let id=text(v,if kind=="root"{"authority_id"}else{"ceiling_id"})?;
            let dg=digest(schema,v)?;
            if kind=="root" {
                if time(v,"installed_at")?>self.clock()? {return Err(Error::Expired);}
                let issuer=text(v,"issuer_principal_id")?; self.principal(tx,issuer)?;
                let cap=Scope::parse(&v["scope"])?.cap(integer(v,"max_uses")?)?;
                tx.execute("INSERT INTO vrx_delegation.roots(tenant_id,id,organization_id,issuer_id,payload,digest,cap) VALUES($1,$2,$3,$4,$5,$6,$7)",&[&self.tenant,&id,&self.organization,&issuer,&v.to_string(),&dg,&cap])?;
            } else {
                let agent=text(v,"agent_id")?;
                tx.query_opt("SELECT agent_id FROM vrx_identity.agents WHERE tenant_id=$1 AND organization_id=$2 AND agent_id=$3 AND status='active'",&[&self.tenant,&self.organization,&agent])?.ok_or(Error::Revoked)?;
                tx.execute("INSERT INTO vrx_delegation.ceilings(tenant_id,id,organization_id,agent_id,payload,digest) VALUES($1,$2,$3,$4,$5,$6)",&[&self.tenant,&id,&self.organization,&agent,&v.to_string(),&dg])?;
            }
            let generation=self.bump(tx)?; let event=self.event(tx,actor,"install",id,1,generation,None)?;
            let result=mutation(&self.tenant,id,&dg,"active",1,generation,&event,None);
            self.remember(tx,actor,"install",key,&d,&result)?; Ok(result)
        })
    }
    /// Purpose-bound key history is operator configuration, not wire data.
    pub fn install_trust(
        &self,
        identity: &mut IdentityStore,
        operator: &Operator,
        history: &Value,
        fresh_until: i64,
        expected: i64,
    ) -> Result<Value> {
        keys_with_p256(history, &self.tenant, self.p256_enabled)?;
        if fresh_until <= self.clock()?.timestamp_millis() || expected < 0 {
            return Err(Error::Configuration);
        }
        let dg = veraxiv_crypto::raw_digest(
            &veraxiv_crypto::canonicalize_value(history).map_err(|_| Error::Malformed)?,
        );
        identity.with_operator(operator,&self.tenant,|tx|self.lock(tx),|tx,_,actor| {
            let row=tx.query_opt("SELECT revision FROM vrx_delegation.trust WHERE tenant_id=$1",&[&self.tenant])?;
            if row.map_or(0,|r|r.get::<_,i64>(0))!=expected {return Err(Error::Conflict);}
            tx.execute("INSERT INTO vrx_delegation.trust VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(tenant_id) DO UPDATE SET revision=excluded.revision,history=excluded.history,key_digest=excluded.key_digest,fresh_until=excluded.fresh_until WHERE vrx_delegation.trust.profile_id=excluded.profile_id",&[&self.tenant,&self.profile,&(expected+1),&history.to_string(),&dg,&fresh_until])?;
            let generation=self.bump(tx)?; self.event(tx,actor,"trust",&self.profile,expected+1,generation,None)?;
            Ok(json!({"revision":expected+1,"delegation_generation":generation}))
        })
    }
    pub fn create(
        &self,
        identity: &mut IdentityStore,
        context: &AuthenticatedContext,
        request: &Value,
        signer: &dyn ScopedSigner,
        signing_key: &TrustedKey,
    ) -> Result<Value> {
        validate("delegation-create-request", request)?;
        if context.tenant_hint() != self.tenant {
            return Err(Error::Missing);
        }
        let n = self.clock()?;
        // Prepare and sign outside the authority transaction. Import rechecks
        // principal, full ancestry and exact CURRENT trust before storing.
        let mut v = request.clone();
        v.as_object_mut().unwrap().remove("idempotency_key");
        v["kind"] = json!("delegation-grant");
        v["tenant_id"] = json!(self.tenant);
        v["grant_id"] = json!(fresh_id()?);
        v["issuer_principal_id"] = json!(context.principal_hint());
        v["issuer"] = json!(signing_key.issuer);
        v["algorithm"] = json!(signing_key.algorithm);
        v["key_id"] = json!(signing_key.key_id);
        v["issued_at"] = json!(instant(n));
        // An immediate grant begins no earlier than its real signature time.
        // Moving a proposed past start forward narrows the interval. Future
        // not-before remains unavailable in this active-at-issuance profile.
        if time(request, "not_before")? > n {
            return Err(Error::Expired);
        }
        v["not_before"] = json!(instant(n));
        v["scope"] = Scope::parse(&v["scope"])?.value();
        let mut nonce = [0u8; 32];
        getrandom::getrandom(&mut nonce).map_err(|_| Error::Storage)?;
        v["nonce"] = json!(URL_SAFE_NO_PAD.encode(nonce));
        let raw=serde_json::to_vec(&v).map_err(|_|Error::Malformed)?;
        let signed=if v["schema_version"]=="2.0"{
            veraxiv_crypto::signing::sign_exact_v2(signer,&raw,n,self.p256_enabled)
        }else{signer.sign(&raw,n)}.map_err(|_|Error::Signature)?;
        let envelope = veraxiv_crypto::parse(&signed).map_err(|_| Error::Malformed)?;
        self.import_inner(
            identity,
            context,
            &envelope,
            text(request, "idempotency_key")?,
            "create",
            &veraxiv_crypto::raw_digest(
                &veraxiv_crypto::canonicalize_value(request).map_err(|_| Error::Malformed)?,
            ),
        )
    }
    pub fn import(
        &self,
        identity: &mut IdentityStore,
        context: &AuthenticatedContext,
        request: &Value,
    ) -> Result<Value> {
        validate("delegation-import-request", request)?;
        self.import_inner(
            identity,
            context,
            &request["envelope"],
            text(request, "idempotency_key")?,
            "import",
            &veraxiv_crypto::raw_digest(
                &veraxiv_crypto::canonicalize_value(request).map_err(|_| Error::Malformed)?,
            ),
        )
    }
    fn import_inner(
        &self,
        identity: &mut IdentityStore,
        context: &AuthenticatedContext,
        envelope: &Value,
        key: &str,
        op: &str,
        request_digest: &str,
    ) -> Result<Value> {
        if context.tenant_hint() != self.tenant {
            return Err(Error::Missing);
        }
        let (history, revision, key_digest) =
            identity.delegation_verification_snapshot(&self.tenant, &self.profile)?;
        let preliminary = Trust {
            keys: keys_with_p256(&parse_stored(&history)?, &self.tenant, self.p256_enabled)?,
            revision,
            digest: key_digest,
            expiry: i64::MAX,
        };
        self.verify(envelope, &preliminary)?;
        identity.with_current(context,|tx|self.lock(tx),|tx,actor| {
            self.actor(actor)?;
            let trust=self.trust(tx)?;
            if trust.revision!=preliminary.revision || trust.digest!=preliminary.digest {return Err(Error::Stale);}
            let ceiling=tx.query_opt("SELECT id FROM vrx_delegation.ceilings WHERE tenant_id=$1 AND agent_id=$2 AND status='active'",&[&self.tenant,&actor.agent()])?.ok_or(Error::Missing)?;
            let ceiling=self.node(tx,"ceiling",ceiling.get(0))?;ceiling.current(self.clock()?,false)?;
            let (result,deadline)=self.store_import(tx,actor.principal(),Some(actor.binding()),envelope,key,op,request_digest,&trust,&ceiling.payload)?;
            actor.require_valid_until_ms(deadline);
            Ok(result)
        })
    }
    #[allow(clippy::too_many_arguments)]
    fn store_import(
        &self,
        tx: &mut Transaction<'_>,
        principal: &str,
        issuing_binding: Option<&str>,
        envelope: &Value,
        key: &str,
        op: &str,
        request_digest: &str,
        trust: &Trust,
        ceiling: &Value,
    ) -> Result<(Value, i64)> {
        let dg = self.verify(envelope, trust)?;
        let v = &envelope["payload"];
        if v["issuer_principal_id"] != principal {
            return Err(Error::Forbidden);
        }
        if let Some(result) = self.old(tx, principal, op, key, request_digest)? {
            return Ok((result, trust.expiry));
        }
        active(v, self.clock()?)?;
        let mut deadline = time(v, "expires_at")?
            .timestamp_millis()
            .min(trust.expiry)
            .min(time(ceiling, "expires_at")?.timestamp_millis());
        let signing_key = trust
            .keys
            .iter()
            .find(|k| v["key_id"] == k.key_id && v["issuer"] == k.issuer)
            .ok_or(Error::Signature)?;
        deadline = deadline.min(signing_key.not_after.timestamp_millis());
        self.principal(tx, principal)?;
        self.principal(tx, text(v, "subject_principal_id")?)?;
        active(ceiling, self.clock()?)?;
        if !Scope::parse(&v["scope"])?.narrows(&Scope::parse(&ceiling["scope"])?) {
            return Err(Error::Scope);
        }
        let id = text(v, "grant_id")?;
        let ancestry = &v["ancestry"];
        let (parent, root, reference) = if ancestry["type"] == "parent" {
            let r = &ancestry["grant"];
            let chain = self.chain(tx, text(r, "id")?, trust, true)?;
            if chain.len() >= 33 || chain.iter().any(|node| node.id == id) {
                return Err(Error::Depth);
            }
            let leaf = chain.last().unwrap();
            if leaf.payload["subject_principal_id"] != principal
                || leaf.digest != text(r, "digest")?
            {
                return Err(Error::Scope);
            }
            for p in &chain {
                narrows(v, &p.payload)?;
                deadline = deadline
                    .min(time(&p.payload, "expires_at")?.timestamp_millis())
                    .min(p.issuer_expiry_ms);
            }
            (Some(leaf.id.clone()), None, leaf.digest.clone())
        } else {
            let r = &ancestry["root_authority"];
            let root = self.node(tx, "root", text(r, "id")?)?;
            root.current(self.clock()?, true)?;
            if root.payload["issuer_principal_id"] != principal || root.digest != text(r, "digest")?
            {
                return Err(Error::Forbidden);
            }
            narrows(v, &root.payload)?;
            (None, Some(root.id), root.digest)
        };
        let cap = Scope::parse(&v["scope"])?.cap(integer(v, "max_uses")?)?;
        let parent_digest = parent.as_ref().map(|_| reference.clone());
        let root_digest = root.as_ref().map(|_| reference.clone());
        tx.execute("INSERT INTO vrx_delegation.grants(tenant_id,id,organization_id,issuer_id,subject_id,nonce,payload,envelope,digest,parent_id,parent_digest,root_id,root_digest,cap,issuing_binding) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)",&[&self.tenant,&id,&self.organization,&principal,&text(v,"subject_principal_id")?,&text(v,"nonce")?,&v.to_string(),&envelope.to_string(),&dg,&parent,&parent_digest,&root,&root_digest,&cap,&issuing_binding])?;
        let generation = self.bump(tx)?;
        let event = self.event(tx, principal, "import", id, 1, generation, None)?;
        let result = mutation(
            &self.tenant,
            id,
            &dg,
            "active",
            1,
            generation,
            &event,
            Some(envelope),
        );
        self.remember(tx, principal, op, key, request_digest, &result)?;
        if self.clock()?.timestamp_millis() >= deadline {
            return Err(Error::Expired);
        }
        Ok((result, deadline))
    }
    /// Explicit operator issuance maps kernel scope to its enrolled delegator
    /// from server configuration. Neither the body nor the service signing key
    /// chooses the accountable principal.
    pub fn import_operator(
        &self,
        identity: &mut IdentityStore,
        operator: &Operator,
        request: &Value,
        maximum: &Value,
    ) -> Result<Value> {
        validate("delegation-import-request", request)?;
        validate("delegation-root-authority", maximum)?;
        if maximum["tenant_id"] != self.tenant || maximum["organization_id"] != self.organization {
            return Err(Error::Configuration);
        }
        let principal = text(maximum, "issuer_principal_id")?;
        let (history, revision, key_digest) =
            identity.delegation_verification_snapshot(&self.tenant, &self.profile)?;
        let preliminary = Trust {
            keys: keys_with_p256(&parse_stored(&history)?, &self.tenant, self.p256_enabled)?,
            revision,
            digest: key_digest,
            expiry: i64::MAX,
        };
        self.verify(&request["envelope"], &preliminary)?;
        let request_digest = veraxiv_crypto::raw_digest(
            &veraxiv_crypto::canonicalize_value(request).map_err(|_| Error::Malformed)?,
        );
        identity.with_operator(
            operator,
            &self.tenant,
            |tx| self.lock(tx),
            |tx, _, _| {
                let trust = self.trust(tx)?;
                if trust.revision != preliminary.revision || trust.digest != preliminary.digest {
                    return Err(Error::Stale);
                }
                let (result, _) = self.store_import(
                    tx,
                    principal,
                    None,
                    &request["envelope"],
                    text(request, "idempotency_key")?,
                    "operator-import",
                    &request_digest,
                    &trust,
                    maximum,
                )?;
                Ok(result)
            },
        )
    }

    fn scope_state(&self,tx:&mut Transaction<'_>,actor:&CurrentIdentity<'_>,leaf:&str,capacity:bool)->Result<ScopeState>{
        self.actor(actor)?;
        let trust = self.trust_current(tx,Some(actor))?;
        let nodes = self.chain_current(tx, leaf, &trust, capacity,Some(actor))?;
        if nodes.last().unwrap().payload["subject_principal_id"] != actor.principal() {
            return Err(Error::Missing);
        }
        let ceiling_row=tx.query_opt("SELECT id FROM vrx_delegation.ceilings WHERE tenant_id=$1 AND agent_id=$2 AND status='active'",&[&self.tenant,&actor.agent()])?.ok_or(Error::Missing)?;
        let ceiling = self.node(tx, "ceiling", ceiling_row.get(0))?;
        self.node_current(&ceiling,Some(actor),false)?;
        let mut scope = Scope::parse(&ceiling.payload["scope"])?;
        let mut authority_until = time(&ceiling.payload, "expires_at")?.timestamp_millis();
        for node in nodes.iter().filter(|n| n.kind == "grant") {
            let key = trust
                .keys
                .iter()
                .find(|k| node.payload["key_id"] == k.key_id && node.payload["issuer"] == k.issuer)
                .ok_or(Error::Signature)?;
            authority_until = authority_until.min(key.not_after.timestamp_millis());
            // A known compromise cutoff must also bound work after this
            // snapshot, including credential and lock waits. Retirement alone
            // continues to preserve previously issued grants.
            if let Some(invalid_from) = key.invalid_from {
                authority_until = authority_until.min(invalid_from.timestamp_millis());
            }
        }
        for node in &nodes {
            scope.intersection(&Scope::parse(&node.payload["scope"])?)?;
            authority_until = authority_until
                .min(time(&node.payload, "expires_at")?.timestamp_millis())
                .min(node.issuer_expiry_ms);
        }
        let until=authority_until.min(trust.expiry).min((actor.valid_until() as i64)*1000);
        actor.require_valid_until_ms(until);
        if self.clock_window(Some(actor))?.1.timestamp_millis()>=until{return Err(Error::Expired);}
        Ok(ScopeState{scope,nodes,ceiling,trust,until,authority_until})
    }
    fn snapshot(
        &self,
        tx: &mut Transaction<'_>,
        actor: &CurrentIdentity<'_>,
        leaf: &str,
        facts: &Value,
        capacity: bool,
    ) -> Result<(Value, Vec<Node>)> {
        validate("delegation-action-facts",facts)?;
        let ScopeState{scope,nodes,ceiling,trust,until,..}=self.scope_state(tx,actor,leaf,capacity)?;
        scope.check(facts)?;
        let (profile, revision, key) = actor.profile();
        let snapshot = json!({"schema_version":"1.0","tenant_id":self.tenant,"organization_id":self.organization,"principal_id":actor.principal(),"agent_id":actor.agent(),"instance_id":actor.instance(),"identity_generation":actor.generation(),"delegation_generation":self.generation(tx)?,"trust_refs":[{"profile_kind":"identity","profile_id":profile,"revision":revision,"key_digest":key},{"profile_kind":"delegation","profile_id":self.profile,"revision":trust.revision,"key_digest":trust.digest}],"root_ref":nodes[0].reference(),"ceiling_ref":ceiling.reference(),"chain":nodes[1..].iter().map(Node::reference).collect::<Vec<_>>(),"effective_scope":scope.value(),"obligations":scope.obligations(),"valid_until":instant(DateTime::from_timestamp_millis(until).ok_or(Error::Clock)?)});
        let mut snapshot=snapshot;
        if facts["schema_version"]=="2.0"{
            snapshot["schema_version"]=json!("2.0");snapshot["kind"]=json!("delegation-state");
            snapshot["action_digest"]=facts["action_digest"].clone();snapshot["arguments_commitment"]=facts["arguments_commitment"].clone();
            snapshot["budget_definition_digest"]=json!(veraxiv_crypto::raw_digest(&veraxiv_crypto::canonicalize_value(&json!(["veraxiv:generic-budget-definitions:v2",[]])).map_err(|_|Error::Malformed)?));
        }
        validate("delegation-state", &snapshot)?;
        actor.require_valid_until_ms(until);
        if self.clock_window(Some(actor))?.1.timestamp_millis() >= until {
            return Err(Error::Expired);
        }
        Ok((snapshot, nodes))
    }
    pub fn validate_current(
        &self,
        identity: &mut IdentityStore,
        context: &AuthenticatedContext,
        request: &Value,
    ) -> Result<Value> {
        validate("delegation-validation-request", request)?;
        identity.with_current(context,|tx|self.lock(tx),|tx,actor| {
            let (snapshot,_)=self.snapshot(tx,actor,text(request,"leaf_id")?,&request["facts"],true)?;
            let dg=digest("delegation-state",&snapshot)?;
            if request.get("expected_state_digest").is_some_and(|d|d.as_str()!=Some(&dg)) {return Err(Error::Stale);}
            let generation=self.generation(tx)?;
            self.event(tx,actor.principal(),"validate",text(request,"leaf_id")?,1,generation,Some(text(&request["facts"],"action_id")?))?;
            Ok(json!({"schema_version":snapshot["schema_version"],"status":"VALID","tenant_id":self.tenant,"action_id":request["facts"]["action_id"],"state_digest":dg,"snapshot":snapshot}))
        })
    }
    pub fn inspect(
        &self,
        identity: &mut IdentityStore,
        context: &AuthenticatedContext,
        request: &Value,
    ) -> Result<Value> {
        validate("delegation-inspect-request", request)?;
        identity.with_current(context,|tx|self.lock(tx),|tx,actor| {
            self.actor(actor)?;let trust=self.trust(tx)?;
            let nodes=self.chain(tx,text(request,"leaf_id")?,&trust,false)?;
            if nodes.last().unwrap().payload["subject_principal_id"]!=actor.principal() {return Err(Error::Missing);}
            let generation = self.generation(tx)?;
            self.event(tx, actor.principal(), "inspect", text(request,"leaf_id")?, nodes.last().unwrap().version, generation, None)?;
            actor.require_valid_until_ms(trust.expiry);
            // Informational inventory; live validation still mandatory.
            Ok(json!({"tenant_id":self.tenant,"informational":true,"chain":nodes.iter().map(|n|json!({"reference":n.reference(),"charged":n.charged,"reserved":n.reserved,"cap":n.cap,"payload":n.payload})).collect::<Vec<_>>()}))
        })
    }
    pub fn revoke(
        &self,
        identity: &mut IdentityStore,
        context: &AuthenticatedContext,
        request: &Value,
    ) -> Result<Value> {
        validate("delegation-revoke-request", request)?;
        identity.with_current(
            context,
            |tx| self.lock(tx),
            |tx, actor| {
                self.actor(actor)?;
                let node = self.node(tx, "grant", text(request, "grant_id")?)?;
                if node.payload["issuer_principal_id"] != actor.principal() {
                    return Err(Error::Forbidden);
                }
                self.revoke_inner(
                    tx,
                    actor.principal(),
                    "grant",
                    &node.id,
                    integer(request, "expected_version")?,
                    text(request, "idempotency_key")?,
                    request,
                )
            },
        )
    }
    pub fn admin_revoke(
        &self,
        identity: &mut IdentityStore,
        operator: &Operator,
        request: &Value,
    ) -> Result<Value> {
        validate("delegation-admin-revoke-request", request)?;
        if request["tenant_id"] != self.tenant {
            return Err(Error::Missing);
        }
        identity.with_operator(
            operator,
            &self.tenant,
            |tx| self.lock(tx),
            |tx, _, actor| {
                self.revoke_inner(
                    tx,
                    actor,
                    text(request, "target_kind")?,
                    text(request, "target_id")?,
                    integer(request, "expected_version")?,
                    text(request, "idempotency_key")?,
                    request,
                )
            },
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn revoke_inner(
        &self,
        tx: &mut Transaction<'_>,
        actor: &str,
        kind: &str,
        id: &str,
        expected: i64,
        key: &str,
        request: &Value,
    ) -> Result<Value> {
        let d = veraxiv_crypto::raw_digest(
            &veraxiv_crypto::canonicalize_value(request).map_err(|_| Error::Malformed)?,
        );
        if let Some(result) = self.old(tx, actor, "revoke", key, &d)? {
            return Ok(result);
        }
        let node = self.node(tx, kind, id)?;
        if node.revoked {
            let row=tx.query_one("SELECT result FROM vrx_delegation.revocations WHERE tenant_id=$1 AND kind=$2 AND id=$3",&[&self.tenant,&kind,&id])?;
            let result = parse_stored(row.get(0))?;
            self.remember(tx, actor, "revoke", key, &d, &result)?;
            return Ok(result);
        }
        let (version, generation, event) = {
            if node.version != expected {
                return Err(Error::Stale);
            }
            let version: i64 = tx
                .query_one(
                    "SELECT vrx_delegation.revoke_node($1,$2,$3,$4)",
                    &[&self.tenant, &table(kind)?, &id, &expected],
                )?
                .try_get(0)
                .map_err(|_| Error::Stale)?;
            let generation = self.bump(tx)?;
            let event = self.event(tx, actor, "revoke", id, version, generation, None)?;
            (version, generation, event)
        };
        let result = mutation(
            &self.tenant,
            id,
            &node.digest,
            "revoked",
            version,
            generation,
            &event,
            None,
        );
        tx.execute(
            "INSERT INTO vrx_delegation.revocations VALUES($1,$2,$3,$4,$5)",
            &[&self.tenant, &kind, &id, &result.to_string(), &event],
        )?;
        self.remember(tx, actor, "revoke", key, &d, &result)?;
        Ok(result)
    }

    /// In-process claim composition only. No workload/admin wire operation can
    /// call this or turn its result into a dispatch permit. T11 adds signed ALLOW
    /// and durable claim checks in the same transaction via the methods below.
    /// Final native fence for an already durably consumed action. The installed
    /// driver alone may perform its deadline-bounded send inside this closure.
    pub fn with_dispatch_claim<T>(&self,identity:&mut IdentityStore,context:&AuthenticatedContext,deadline_ms:i64,
        operation:impl FnOnce(&mut ClaimTransaction<'_,'_>)->Result<T>)->Result<T>{
        identity.with_dispatch_current(context,deadline_ms,|tx|self.lock(tx),|tx,actor|{
            self.actor(actor)?;let mut claim=ClaimTransaction{authority:self,tx,actor};operation(&mut claim)
        })
    }
    pub fn with_claim<T>(
        &self,
        identity: &mut IdentityStore,
        context: &AuthenticatedContext,
        operation: impl FnOnce(&mut ClaimTransaction<'_, '_>) -> Result<T>,
    ) -> Result<T> {
        identity.with_current(
            context,
            |tx| self.lock(tx),
            |tx, actor| {
                self.actor(actor)?;
                let mut claim = ClaimTransaction {
                    authority: self,
                    tx,
                    actor,
                };
                operation(&mut claim)
            },
        )
    }
}
struct ScopeState{scope:Scope,nodes:Vec<Node>,ceiling:Node,trust:Trust,until:i64,authority_until:i64}
/// Current transaction-scoped grant data for native task narrowing. It is not a
/// permission to dispatch and has no public wire/deserialization constructor.
/// Read-only current ancestry facts. This type cannot supply mutation capacity
/// or be passed to the generic dispatch/admission APIs.
pub struct GenericReadScope{scope:crate::generic_scope::GenericScope}
impl GenericReadScope{pub fn scope(&self)->&crate::generic_scope::GenericScope{&self.scope}}
pub struct GenericScopeFacts{scope:crate::generic_scope::GenericScope,valid_until:DateTime<Utc>,authority_until:DateTime<Utc>,generation:i64,leaf_ref:Value,ancestry_digest:String,root_use_limit:u64,budget_scopes:Vec<Value>}
impl GenericScopeFacts{
    pub fn scope(&self)->&crate::generic_scope::GenericScope{&self.scope}
    pub fn valid_until(&self)->DateTime<Utc>{self.valid_until}
    /// Grant/ceiling/issuer lifetime only. Task creation must additionally bind
    /// the current instance/binding lifetime; fresh authentication is required
    /// for each later action and cannot refresh this immutable task deadline.
    pub fn authority_until(&self)->DateTime<Utc>{self.authority_until}
    pub fn generation(&self)->i64{self.generation}
    pub fn leaf_ref(&self)->&Value{&self.leaf_ref}
    pub fn ancestry_digest(&self)->&str{&self.ancestry_digest}
    pub fn root_use_limit(&self)->u64{self.root_use_limit}
    pub fn budget_scopes(&self)->&[Value]{&self.budget_scopes}
}
pub struct ClaimTransaction<'a, 'tx> {
    authority: &'a Authority,
    tx: &'a mut Transaction<'tx>,
    actor: &'a CurrentIdentity<'a>,
}
impl<'a, 'tx> ClaimTransaction<'a, 'tx> {
    /// In-process runtime composition only. T11 uses this locked transaction
    /// for signed-decision/policy/fence checks and durable admission/cancellation.
    /// Database credentials and this value are never given to a wire client.
    pub fn transaction(&mut self) -> &mut Transaction<'tx> {
        self.tx
    }

    pub fn identity(&self) -> &CurrentIdentity<'_> {
        self.actor
    }
    /// Cross-crate native composition under these same current identity and
    /// authority locks. No wire context or extra permission is constructed.
    pub fn with_locked_identity<T,E>(&mut self,operation:impl FnOnce(&mut Transaction<'tx>,&CurrentIdentity<'_>)->std::result::Result<T,E>)->std::result::Result<T,E>{
        operation(self.tx,self.actor)
    }

    /// The existing full ancestry/trust/ceiling path, without inventing an
    /// action's resource/effect facts merely to create a bounded task.
    pub fn generic_scope(&mut self,leaf:&str)->Result<GenericScopeFacts>{self.generic_scope_capacity(leaf,true)}
    pub fn generic_scope_for_read(&mut self,leaf:&str)->Result<GenericReadScope>{
        let state=self.authority.scope_state(self.tx,self.actor,leaf,false)?;
        Ok(GenericReadScope{scope:crate::generic_scope::GenericScope::parse(&state.scope.value())?})
    }

    /// Existing reservation/consumption proves OWN capacity, never new capacity.
    /// Exact current identity, ancestry, ceiling and revocation checks still run.
    pub fn generic_scope_for_action(&mut self,leaf:&str,action:&str,digest:&str)->Result<GenericScopeFacts>{
        let row=self.tx.query_opt("SELECT leaf_id,principal_id,action_digest,status FROM vrx_delegation.ledger WHERE tenant_id=$1 AND action_id=$2",&[&self.actor.tenant(),&action])?;
        if let Some(row)=row{
            if row.get::<_,&str>("leaf_id")!=leaf||row.get::<_,&str>("principal_id")!=self.actor.principal()||row.get::<_,&str>("action_digest")!=digest||!["RESERVED","CONSUMED"].contains(&row.get::<_,&str>("status")){return Err(Error::Conflict);}
            self.generic_scope_capacity(leaf,false)
        }else{self.generic_scope_capacity(leaf,true)}
    }
    fn generic_scope_capacity(&mut self,leaf:&str,capacity:bool)->Result<GenericScopeFacts>{
        let state=self.authority.scope_state(self.tx,self.actor,leaf,capacity)?;
        let scope=crate::generic_scope::GenericScope::parse(&state.scope.value())?;
        let ancestry_digest=veraxiv_crypto::raw_digest(&veraxiv_crypto::canonicalize_value(&json!(["veraxiv:generic-delegation-chain:v2",self.actor.tenant(),state.nodes.iter().map(Node::reference).collect::<Vec<_>>(),state.ceiling.reference()])).map_err(|_|Error::Malformed)?);
        let root_use_limit=u64::try_from(state.nodes.iter().find(|n|n.kind=="root").ok_or(Error::Missing)?.cap).map_err(|_|Error::Malformed)?;
        let mut budget_scopes=state.nodes.iter().map(|n|json!({"kind":n.kind,"id":n.id,"scope":n.payload["scope"],"expires_at":n.payload["expires_at"]})).collect::<Vec<_>>();
        budget_scopes.push(json!({"kind":"ceiling","id":state.ceiling.id,"scope":state.ceiling.payload["scope"],"expires_at":state.ceiling.payload["expires_at"]}));
        Ok(GenericScopeFacts{budget_scopes,scope,valid_until:DateTime::from_timestamp_millis(state.until).ok_or(Error::Clock)?,authority_until:DateTime::from_timestamp_millis(state.authority_until).ok_or(Error::Clock)?,ancestry_digest,root_use_limit,
            generation:self.authority.generation(self.tx)?,leaf_ref:state.nodes.last().ok_or(Error::Missing)?.reference()})
    }

    /// Revalidates a proposed action against the current delegation chain and
    /// returns its canonical snapshot without reserving finite-use capacity.
    /// The caller must bind a signed decision to this snapshot and recheck it
    /// before execution; this read is only valid inside the current locked tx.
    pub fn validate_delegation(&mut self, leaf: &str, facts: &Value) -> Result<Value> {
        let (snapshot, _) = self
            .authority
            .snapshot(self.tx, self.actor, leaf, facts, false)?;
        Ok(snapshot)
    }

    /// Called by the trusted runtime after current policy/claim verification.
    /// Facts are supplied by a registered normalizer, not a workload body.
    pub fn reserve(&mut self, leaf: &str, facts: &Value, fence: i64) -> Result<Value> {
        if fence <= 0 {
            return Err(Error::Malformed);
        }
        let a = self.authority;
        let (snapshot, nodes) = a.snapshot(self.tx, self.actor, leaf, facts, false)?;
        let action = text(facts, "action_id")?;
        let action_digest = text(facts, "action_digest")?;
        let chain_digest = veraxiv_crypto::raw_digest(
            &veraxiv_crypto::canonicalize_value(&json!(
                nodes
                    .iter()
                    .map(|n| json!({"id":n.id,"digest":n.digest}))
                    .collect::<Vec<_>>()
            ))
            .map_err(|_| Error::Malformed)?,
        );
        let old = self.tx.query_opt(
            "SELECT * FROM vrx_delegation.ledger WHERE tenant_id=$1 AND action_id=$2",
            &[&a.tenant, &action],
        )?;
        if let Some(row) = &old {
            if row.get::<_, &str>("action_digest") != action_digest
                || row.get::<_, &str>("leaf_id") != leaf
                || row.get::<_, &str>("chain_digest") != chain_digest
                || row.get::<_, &str>("principal_id") != self.actor.principal()
            {
                return Err(Error::Conflict);
            }
            if row.get::<_, &str>("status") != "RELEASED" {
                if row.get::<_, i64>("fence") != fence {
                    return Err(Error::Conflict);
                }
                let mut result = ledger(row);
                result["snapshot"] = snapshot;
                return Ok(result);
            }
            if fence <= row.get::<_, i64>("fence") {
                return Err(Error::Replay);
            }
        }
        for node in &nodes {
            a.node_current(node,Some(self.actor),true)?;
        }
        if old.is_some() {
            self.tx.execute("UPDATE vrx_delegation.ledger SET status='RESERVED',fence=$3,version=version+1 WHERE tenant_id=$1 AND action_id=$2",&[&a.tenant,&action,&fence])?;
        } else {
            self.tx.execute("INSERT INTO vrx_delegation.ledger(tenant_id,action_id,action_digest,leaf_id,chain_digest,principal_id,fence,status) VALUES($1,$2,$3,$4,$5,$6,$7,'RESERVED')",&[&a.tenant,&action,&action_digest,&leaf,&chain_digest,&self.actor.principal(),&fence])?;
        }
        for node in &nodes {
            self.tx.execute(
                "SELECT vrx_delegation.account($1,$2,$3,1,0)",
                &[&a.tenant, &table(&node.kind)?, &node.id],
            )?;
            if old.is_none() {
                let (grant, root) = if node.kind == "root" {
                    (None, Some(node.id.clone()))
                } else {
                    (Some(node.id.clone()), None)
                };
                self.tx.execute(
                    "INSERT INTO vrx_delegation.members VALUES($1,$2,$3,$4)",
                    &[&a.tenant, &action, &grant, &root],
                )?;
            }
        }
        let generation = a.generation(self.tx)?;
        a.event(
            self.tx,
            self.actor.principal(),
            "reserve",
            leaf,
            1,
            generation,
            Some(action),
        )?;
        let row = self.tx.query_one(
            "SELECT * FROM vrx_delegation.ledger WHERE tenant_id=$1 AND action_id=$2",
            &[&a.tenant, &action],
        )?;
        let mut result = ledger(&row);
        result["snapshot"] = snapshot;
        Ok(result)
    }
    /// T11 must durably insert its actual admission in this SAME transaction
    /// before returning. This library has no target, decision or dispatch path.
    pub fn consume(&mut self, leaf: &str, facts: &Value, fence: i64) -> Result<Value> {
        let a = self.authority;
        let row = self
            .tx
            .query_opt(
                "SELECT leaf_id FROM vrx_delegation.ledger WHERE tenant_id=$1 AND action_id=$2",
                &[&a.tenant, &text(facts, "action_id")?],
            )?
            .ok_or(Error::Missing)?;
        if row.get::<_, &str>(0) != leaf {
            return Err(Error::Conflict);
        }
        a.snapshot(self.tx, self.actor, leaf, facts, false)?; // Own reserved capacity is already held.
        self.transition(facts, fence, "CONSUMED")
    }
    /// Durable cancellation must be recorded by the runtime in this transaction.
    /// RESERVED is proof of no consumption; cancellation invalidates its fence.
    /// Timeout/lease expiry is never a reason to call this interface.
    pub fn cancel_before_admission(&mut self, facts: &Value, fence: i64) -> Result<Value> {
        self.transition(facts, fence, "RELEASED")
    }
    fn transition(&mut self, facts: &Value, fence: i64, status: &str) -> Result<Value> {
        validate("delegation-action-facts", facts)?;
        let a = self.authority;
        let action = text(facts, "action_id")?;
        let row = self
            .tx
            .query_opt(
                "SELECT * FROM vrx_delegation.ledger WHERE tenant_id=$1 AND action_id=$2",
                &[&a.tenant, &action],
            )?
            .ok_or(Error::Missing)?;
        if row.get::<_, &str>("action_digest") != text(facts, "action_digest")?
            || row.get::<_, i64>("fence") != fence
            || row.get::<_, &str>("principal_id") != self.actor.principal()
        {
            return Err(Error::Conflict);
        }
        if row.get::<_, &str>("status") == status {
            return Ok(ledger(&row));
        }
        if row.get::<_, &str>("status") != "RESERVED" {
            return Err(Error::Replay);
        }
        for member in self.tx.query("SELECT grant_id,root_id FROM vrx_delegation.members WHERE tenant_id=$1 AND action_id=$2",&[&a.tenant,&action])? {
            let grant:Option<String>=member.get(0);let root:Option<String>=member.get(1);
            let (kind,id)=if let Some(g)=grant{("grants",g)}else{("roots",root.ok_or(Error::Storage)?)};
            self.tx.execute("SELECT vrx_delegation.account($1,$2,$3,-1,$4)",&[&a.tenant,&kind,&id,&if status=="CONSUMED"{1i64}else{0i64}])?;
        }
        self.tx.execute("UPDATE vrx_delegation.ledger SET status=$3,version=version+1 WHERE tenant_id=$1 AND action_id=$2",&[&a.tenant,&action,&status])?;
        let generation = a.generation(self.tx)?;
        a.event(
            self.tx,
            self.actor.principal(),
            if status == "CONSUMED" {
                "consume"
            } else {
                "release"
            },
            row.get("leaf_id"),
            row.get::<_, i64>("version") + 1,
            generation,
            Some(action),
        )?;
        let row = self.tx.query_one(
            "SELECT * FROM vrx_delegation.ledger WHERE tenant_id=$1 AND action_id=$2",
            &[&a.tenant, &action],
        )?;
        Ok(ledger(&row))
    }
}
fn ledger(row: &Row) -> Value {
    json!({"tenant_id":row.get::<_,&str>("tenant_id"),"action_id":row.get::<_,&str>("action_id"),"action_digest":row.get::<_,&str>("action_digest"),"leaf_id":row.get::<_,&str>("leaf_id"),"fence":row.get::<_,i64>("fence"),"status":row.get::<_,&str>("status"),"version":row.get::<_,i64>("version")})
}
fn parse_stored(raw: &str) -> Result<Value> {
    veraxiv_crypto::parse(raw.as_bytes()).map_err(|_| Error::Storage)
}
fn table(kind: &str) -> Result<&'static str> {
    match kind {
        "root" => Ok("roots"),
        "grant" => Ok("grants"),
        "ceiling" => Ok("ceilings"),
        _ => Err(Error::Malformed),
    }
}
// Result fields map directly to the closed mutation contract.
#[allow(clippy::too_many_arguments)]
fn mutation(
    t: &str,
    id: &str,
    d: &str,
    status: &str,
    v: i64,
    g: i64,
    event: &str,
    envelope: Option<&Value>,
) -> Value {
    let mut result = json!({"schema_version":"1.0","tenant_id":t,"object_id":id,"digest":d,"status":status,"version":v,"delegation_generation":g,"event_id":event});
    if let Some(e) = envelope {
        result["schema_version"]=e["payload"]["schema_version"].clone();
        result["envelope"] = e.clone();
    }
    result
}
struct Trust {
    revision: i64,
    digest: String,
    keys: Vec<TrustedKey>,
    expiry: i64,
}
struct Node {
    id: String,
    kind: String,
    payload: Value,
    digest: String,
    version: i64,
    revoked: bool,
    charged: i64,
    reserved: i64,
    cap: i64,
    envelope: Option<Value>,
    issuing_binding: Option<String>,
    issuer_expiry_ms: i64,
}
impl Node {
    fn current(&self, n: DateTime<Utc>, capacity: bool) -> Result<()> {
        if self.revoked {
            return Err(Error::Revoked);
        }
        if n.timestamp_millis() >= self.issuer_expiry_ms {
            return Err(Error::Expired);
        }
        active(&self.payload, n)?;
        if capacity && self.cap > 0 && self.charged + self.reserved >= self.cap {
            return Err(Error::Exhausted);
        }
        Ok(())
    }
    fn reference(&self) -> Value {
        json!({"id":self.id,"digest":self.digest,"version":self.version})
    }
}
pub fn keys(history: &Value, tenant: &str) -> Result<Vec<TrustedKey>> { keys_with_p256(history,tenant,false) }
pub fn keys_with_p256(history: &Value, tenant: &str, p256_enabled: bool) -> Result<Vec<TrustedKey>> {
    validate("key-history", history)?;
    veraxiv_crypto::history::trusted_history(&serde_json::to_vec(history).map_err(|_|Error::Malformed)?,tenant,"delegation-grant",p256_enabled)
        .map_err(|error|match error {veraxiv_crypto::Error::Algorithm=>Error::Unsupported,_=>Error::Configuration})
}
