//! Finite scope algebra with conservative exact-set and IAM glob narrowing.
use crate::{Error, Result, integer, text};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Scope {
    sets: BTreeMap<String, BTreeSet<String>>,
    ranges: BTreeMap<String, (i64, i64)>,
    evidence: BTreeMap<String, BTreeSet<String>>,
    generic: Option<crate::generic_scope::GenericScope>,
}
fn set(value: &Value) -> Result<BTreeSet<String>> {
    value
        .as_array()
        .ok_or(Error::Malformed)?
        .iter()
        .map(|v| v.as_str().map(str::to_owned).ok_or(Error::Malformed))
        .collect()
}

fn valid_release_limit(field:&str,value:&str)->bool {
    let hex=|value:&str|value.bytes().all(|byte|byte.is_ascii_digit()||(b'a'..=b'f').contains(&byte));
    match field {
        "release_tag"=>{
            let bytes=value.as_bytes();(2..=127).contains(&bytes.len())&&bytes[0]==b'v'&&bytes[1].is_ascii_digit()
                && bytes[2..].iter().all(|byte|byte.is_ascii_alphanumeric()||b"._-".contains(byte))
                && !value.contains("..")&&!value.ends_with('.')&&!value.ends_with(".lock")
        }
        "release_commit_sha"=>value.len()==40&&value!="0000000000000000000000000000000000000000"&&hex(value),
        "release_artifact_digest"=>value.strip_prefix("sha256:").is_some_and(|digest|digest.len()==64&&hex(digest)),
        _=>false,
    }
}
fn intersect(
    map: &mut BTreeMap<String, BTreeSet<String>>,
    k: &str,
    s: BTreeSet<String>,
) -> Result<()> {
    let merged = map
        .get(k)
        .map_or(s.clone(), |old| old.intersection(&s).cloned().collect());
    if merged.is_empty() {
        return Err(Error::Scope);
    }
    map.insert(k.into(), merged);
    Ok(())
}

fn is_pattern_set(field: &str) -> bool {
    matches!(field, "iam_permission" | "iam_resource_arn")
}

fn glob_matches(pattern: &str, value: &str) -> bool {
    let pattern = pattern.as_bytes();
    let value = value.as_bytes();
    let mut previous = vec![false; value.len() + 1];
    previous[0] = true;
    for token in pattern {
        let mut next = vec![false; value.len() + 1];
        match token {
            b'*' => {
                next[0] = previous[0];
                for index in 1..=value.len() {
                    next[index] = previous[index] || next[index - 1];
                }
            }
            b'?' => {
                next[1..].copy_from_slice(&previous[..value.len()]);
            }
            literal => {
                for index in 1..=value.len() {
                    next[index] = previous[index - 1] && value[index - 1] == *literal;
                }
            }
        }
        previous = next;
    }
    previous[value.len()]
}

// A wildcard child is accepted only when it is byte-identical to the parent
// wildcard. Exact children can safely narrow a parent's simple IAM wildcard.
fn parent_covers_child(parent: &str, child: &str) -> bool {
    if child.contains(['*', '?']) {
        parent == child
    } else {
        glob_matches(parent, child)
    }
}

fn intersect_patterns(
    map: &mut BTreeMap<String, BTreeSet<String>>,
    key: &str,
    incoming: BTreeSet<String>,
) -> Result<()> {
    let Some(existing) = map.get(key) else {
        map.insert(key.into(), incoming);
        return Ok(());
    };
    let mut merged = BTreeSet::new();
    for left in existing {
        for right in &incoming {
            if parent_covers_child(left, right) {
                merged.insert(right.clone());
            } else if parent_covers_child(right, left) {
                merged.insert(left.clone());
            }
        }
    }
    if merged.is_empty() {
        return Err(Error::Scope);
    }
    map.insert(key.into(), merged);
    Ok(())
}

fn check_pattern_facts(facts: &Value, field: &str, allowed: &BTreeSet<String>) -> Result<()> {
    let requested = set(&facts[field])?;
    if requested.is_empty()
        || !requested.iter().all(|value| {
            allowed
                .iter()
                .any(|pattern| parent_covers_child(pattern, value))
        })
    {
        return Err(Error::Scope);
    }
    Ok(())
}
impl Scope {
    /// Parent schema validation is required before calling this parser.
    pub(crate) fn parse(v: &Value) -> Result<Self> {
        if v.get("schema_version").is_some(){
            let generic=crate::generic_scope::GenericScope::parse(v)?;
            return Ok(Self{sets:BTreeMap::new(),ranges:BTreeMap::new(),evidence:BTreeMap::new(),generic:Some(generic)});
        }
        let mut out = Self {
            sets: BTreeMap::new(),
            ranges: BTreeMap::new(),
            evidence: BTreeMap::new(),
            generic:None,
        };
        for (field, wire) in [
            ("action_type", "actions"),
            ("resource_id", "resources"),
            ("task_id", "tasks"),
            ("environment", "environments"),
        ] {
            intersect(&mut out.sets, field, set(&v[wire])?)?;
        }
        for c in v["constraints"].as_array().ok_or(Error::Malformed)? {
            match text(c, "type")? {
                "set" => intersect(&mut out.sets, text(c, "field")?, set(&c["values"])?)?,
                "secret_read" => {
                    for (field,wire) in [("secret_purpose","purposes"),("secret_version","version_ids"),("secret_recipient","recipient_principal_ids")] {
                        intersect(&mut out.sets,field,set(&c[wire])?)?;
                    }
                }
                "release_tag" => {
                    if c.as_object().is_none_or(|object|object.len()!=4){return Err(Error::Scope)}
                    for (field,wire) in [("release_tag","tags"),("release_commit_sha","commit_shas"),("release_artifact_digest","artifact_digests")] {
                        let values=c[wire].as_array().filter(|values|!values.is_empty()&&values.len()<=128).ok_or(Error::Scope)?;
                        let parsed=set(&c[wire])?;
                        if parsed.len()!=values.len()||parsed.iter().any(|value|!valid_release_limit(field,value)){return Err(Error::Scope)}
                        intersect(&mut out.sets,field,parsed)?;
                    }
                }
                "iam_grant" => {
                    let role_arns = set(&c["role_arns"])?;
                    let principal_arns = set(&c["principal_arns"])?;
                    // Role and beneficiary identify exact principals, not policy
                    // patterns. Wildcard permission/resource patterns are handled
                    // separately and can be narrowed conservatively.
                    if role_arns
                        .iter()
                        .chain(&principal_arns)
                        .any(|arn| arn.contains(['*', '?']))
                    {
                        return Err(Error::Scope);
                    }
                    intersect(&mut out.sets, "iam_role_arn", role_arns)?;
                    intersect(
                        &mut out.sets,
                        "iam_principal_arn",
                        set(&c["principal_arns"])?,
                    )?;
                    intersect_patterns(&mut out.sets, "iam_permission", set(&c["permissions"])?)?;
                    intersect_patterns(
                        &mut out.sets,
                        "iam_resource_arn",
                        set(&c["resource_arns"])?,
                    )?;
                }
                "integer_range" => {
                    let field = text(c, "field")?;
                    let (mut min, mut max) = (integer(c, "minimum")?, integer(c, "maximum")?);
                    if field == "spend_minor_units" || (field == "uses" && min > 1) {
                        return Err(Error::Unsupported);
                    }
                    if let Some((a, b)) = out.ranges.get(field) {
                        min = min.max(*a);
                        max = max.min(*b);
                    }
                    if min > max {
                        return Err(Error::Scope);
                    }
                    out.ranges.insert(field.into(), (min, max));
                }
                "required_evidence" => intersect(
                    &mut out.evidence,
                    text(c, "evidence_type")?,
                    set(&c["trust_classes"])?,
                )?,
                _ => return Err(Error::Unsupported),
            }
        }
        if out.sets["action_type"].contains("iam.role.grant")
            && [
                "iam_role_arn",
                "iam_principal_arn",
                "iam_permission",
                "iam_resource_arn",
            ]
            .iter()
            .any(|field| !out.sets.contains_key(*field))
        {
            return Err(Error::Scope);
        }
        if out.sets["action_type"].contains("secret.read")
            && ["secret_purpose","secret_version","secret_recipient"].iter().any(|field|!out.sets.contains_key(*field)) {
            return Err(Error::Scope);
        }
        if out.sets["action_type"].contains("code.release")&&["release_tag","release_commit_sha","release_artifact_digest"].iter().any(|field|!out.sets.contains_key(*field)){return Err(Error::Scope)}
        Ok(out)
    }
    pub(crate) fn narrows(&self, parent: &Self) -> bool {
        match (&self.generic,&parent.generic){(Some(c),Some(p))=>return c.narrows(p),(None,None)=>{},_=>return false}
        parent.sets.iter().all(|(k, s)| {
            self.sets.get(k).is_some_and(|v| {
                if is_pattern_set(k) {
                    v.iter()
                        .all(|child| s.iter().any(|parent| parent_covers_child(parent, child)))
                } else {
                    v.is_subset(s)
                }
            })
        }) && parent
            .ranges
            .iter()
            .all(|(k, (a, b))| self.ranges.get(k).is_some_and(|(x, y)| x >= a && y <= b))
            && parent
                .evidence
                .iter()
                .all(|(k, s)| self.evidence.get(k).is_some_and(|v| v.is_subset(s)))
    }
    pub(crate) fn intersection(&mut self, other: &Self) -> Result<()> {
        match (&mut self.generic,&other.generic){(Some(c),Some(p))=>return c.intersection(p),(None,None)=>{},_=>return Err(Error::Scope)}
        for (k, s) in &other.sets {
            if is_pattern_set(k) {
                intersect_patterns(&mut self.sets, k, s.clone())?;
            } else {
                intersect(&mut self.sets, k, s.clone())?;
            }
        }
        for (k, s) in &other.evidence {
            intersect(&mut self.evidence, k, s.clone())?;
        }
        for (k, (a, b)) in &other.ranges {
            let (a, b) = self
                .ranges
                .get(k)
                .map_or((*a, *b), |(x, y)| ((*a).max(*x), (*b).min(*y)));
            if a > b {
                return Err(Error::Scope);
            }
            self.ranges.insert(k.clone(), (a, b));
        }
        Ok(())
    }
    pub(crate) fn cap(&self, max: i64) -> Result<i64> {
        if let Some(g)=&self.generic{return g.cap(max);}
        let cap = self.ranges.get("uses").map_or(max, |(_, b)| max.min(*b));
        if cap <= 0 {
            return Err(Error::Exhausted);
        }
        Ok(cap)
    }
    pub(crate) fn check(&self, facts: &Value) -> Result<()> {
        if let Some(g)=&self.generic{return g.check(facts);}
        for (field, values) in &self.sets {
            if field == "task_id" {
                if !set(&facts["task_ids"])?.is_subset(values) {
                    return Err(Error::Scope);
                }
            } else if field == "iam_permission" {
                check_pattern_facts(facts, "iam_permissions", values)?;
            } else if field == "iam_resource_arn" {
                check_pattern_facts(facts, "iam_resource_arns", values)?;
            } else if !values.contains(text(facts, field)?) {
                return Err(Error::Scope);
            }
        }
        for (field, (a, b)) in &self.ranges {
            if field == "uses" {
                continue;
            } // Trusted live ledger, never client facts.
            let n = integer(facts, field)?;
            if n < *a || n > *b {
                return Err(Error::Scope);
            }
        }
        Ok(())
    }
    pub(crate) fn obligations(&self) -> Value {
        if let Some(g)=&self.generic{return g.obligations();}
        json!(
            self.evidence
                .iter()
                .map(
                    |(t, s)| json!({"type":"required_evidence","evidence_type":t,"trust_classes":s})
                )
                .collect::<Vec<_>>()
        )
    }
    pub(crate) fn value(&self) -> Value {
        if let Some(g)=&self.generic{return g.value();}
        let mut constraints: Vec<Value> = self
            .sets
            .iter()
            .filter(|(k, _)| k.as_str() == "region")
            .map(|(k, s)| json!({"type":"set","field":k,"values":s}))
            .collect();
        if ["release_tag","release_commit_sha","release_artifact_digest"].iter().all(|field|self.sets.contains_key(*field)) {
            constraints.push(json!({"type":"release_tag","tags":self.sets["release_tag"],"commit_shas":self.sets["release_commit_sha"],"artifact_digests":self.sets["release_artifact_digest"]}));
        }
        if [
            "iam_role_arn",
            "iam_principal_arn",
            "iam_permission",
            "iam_resource_arn",
        ]
        .iter()
        .all(|field| self.sets.contains_key(*field))
        {
            constraints.push(json!({
                "type":"iam_grant",
                "role_arns":self.sets["iam_role_arn"],
                "principal_arns":self.sets["iam_principal_arn"],
                "permissions":self.sets["iam_permission"],
                "resource_arns":self.sets["iam_resource_arn"]
            }));
        }
        if ["secret_purpose","secret_version","secret_recipient"].iter().all(|field|self.sets.contains_key(*field)) {
            constraints.push(json!({"type":"secret_read","purposes":self.sets["secret_purpose"],"version_ids":self.sets["secret_version"],"recipient_principal_ids":self.sets["secret_recipient"]}));
        }
        constraints.extend(
            self.ranges.iter().map(
                |(k, (a, b))| json!({"type":"integer_range","field":k,"minimum":a,"maximum":b}),
            ),
        );
        constraints.extend(self.obligations().as_array().unwrap().iter().cloned());
        json!({"actions":self.sets["action_type"],"resources":self.sets["resource_id"],"tasks":self.sets["task_id"],"environments":self.sets["environment"],"constraints":constraints})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn release_scope()->Value {
        let mut s=scope();s["actions"]=json!(["code.release"]);
        s["constraints"]=json!([{"type":"release_tag","tags":["v1.2.3"],"commit_shas":["a".repeat(40)],"artifact_digests":[format!("sha256:{}","b".repeat(64))]}]);s
    }
    fn release_facts()->Value {json!({"action_type":"code.release","resource_id":"repo-a","task_ids":["T1"],"environment":"sandbox","release_tag":"v1.2.3","release_commit_sha":"a".repeat(40),"release_artifact_digest":format!("sha256:{}","b".repeat(64))})}
    #[test]
    fn release_tag_limits_bind_all_dimensions_and_survive_scope_roundtrip() {
        let parsed=Scope::parse(&release_scope()).unwrap();assert!(parsed.check(&release_facts()).is_ok());
        let exported=parsed.value();assert_eq!(exported["constraints"][0]["type"],"release_tag");assert_eq!(Scope::parse(&exported).unwrap(),parsed);
    }
    #[test]
    fn release_tag_limits_cannot_be_absent_empty_or_wildcard() {
        let mut s=release_scope();s["constraints"]=json!([]);assert!(Scope::parse(&s).is_err());
        for field in ["tags","commit_shas","artifact_digests"] {
            for value in [Value::Null,json!([]),json!(["*"])] {let mut s=release_scope();s["constraints"][0][field]=value;assert!(Scope::parse(&s).is_err(),"{field}")}
        }
    }
    #[test]
    fn release_tag_limits_refuse_each_changed_or_missing_fact() {
        let scope=Scope::parse(&release_scope()).unwrap();
        for field in ["release_tag","release_commit_sha","release_artifact_digest"] {
            let mut facts=release_facts();facts[field]=json!("other");assert!(scope.check(&facts).is_err(),"{field}");
            facts=release_facts();facts.as_object_mut().unwrap().remove(field);assert!(scope.check(&facts).is_err(),"{field}");
        }
    }
    #[test]
    fn release_tag_limits_narrow_every_parent_dimension() {
        let child=Scope::parse(&release_scope()).unwrap();
        for (field,value) in [("tags",json!("v1.2.4")),("commit_shas",json!("c".repeat(40))),("artifact_digests",json!(format!("sha256:{}","c".repeat(64))))] {
            let mut broad=release_scope();broad["constraints"][0][field].as_array_mut().unwrap().push(value);
            let parent=Scope::parse(&broad).unwrap();assert!(child.narrows(&parent));assert!(!parent.narrows(&child),"{field}");
        }
    }
    #[test]
    fn release_tag_limits_conflicting_ancestors_cannot_be_merged_into_authority() {
        let mut left=Scope::parse(&release_scope()).unwrap();let original=left.clone();left.intersection(&original).unwrap();assert_eq!(left,original);
        for (field,value) in [("tags",json!(["v1.2.4"])),("commit_shas",json!(["c".repeat(40)])),("artifact_digests",json!([format!("sha256:{}","c".repeat(64))]))] {
            let mut changed=release_scope();changed["constraints"][0][field]=value;
            assert!(original.clone().intersection(&Scope::parse(&changed).unwrap()).is_err(),"{field}");
        }
    }
    #[test]
    fn release_tag_limits_reject_duplicate_malformed_and_unknown_metadata() {
        for field in ["tags","commit_shas","artifact_digests"] {
            let mut changed=release_scope();let value=changed["constraints"][0][field][0].clone();changed["constraints"][0][field].as_array_mut().unwrap().push(value);assert!(Scope::parse(&changed).is_err());
        }
        let mut changed=release_scope();changed["constraints"][0]["force"]=json!(true);assert!(Scope::parse(&changed).is_err());
        changed=release_scope();changed["constraints"][0]["tags"]=json!(["v1.lock"]);assert!(Scope::parse(&changed).is_err());
    }
    fn scope() -> Value {
        json!({"actions":["code.merge"],"resources":["repo-a","repo-b"],"tasks":["T1","T2"],"environments":["sandbox"],"constraints":[]})
    }
    #[test]
    fn deletion_is_separate_authority_from_promotion_and_rollback() {
        for parent_action in ["deploy.promote", "deploy.rollback"] {
            let mut parent = scope(); parent["actions"] = json!([parent_action]);
            let parent = Scope::parse(&parent).unwrap();
            let mut child = scope(); child["actions"] = json!(["cloud.resource.delete"]);
            let deletion = Scope::parse(&child).unwrap();
            assert!(!deletion.narrows(&parent));
            let facts = json!({"action_type":"cloud.resource.delete","resource_id":"repo-a","task_ids":["T1"],"environment":"sandbox"});
            assert!(parent.check(&facts).is_err()); assert!(deletion.check(&facts).is_ok());
        }
    }
    #[test]
    fn rollback_is_separate_authority_and_cannot_expand_promotion_grants() {
        let mut promotion = scope();
        promotion["actions"] = json!(["deploy.promote"]);
        let parent = Scope::parse(&promotion).unwrap();
        let mut rollback = promotion.clone();
        rollback["actions"] = json!(["deploy.rollback"]);
        let requested = Scope::parse(&rollback).unwrap();
        assert!(!requested.narrows(&parent));
        let facts = json!({"action_type":"deploy.rollback","resource_id":"repo-a","task_ids":["T1"],"environment":"sandbox"});
        assert!(parent.check(&facts).is_err());
        assert!(requested.check(&facts).is_ok());
        for (field, value) in [("resource_id", json!("repo-a-other")), ("environment", json!("production")), ("task_ids", json!(["T3"]))] {
            let mut changed = facts.clone(); changed[field] = value;
            assert!(requested.check(&changed).is_err());
        }
    }
    #[test]
    fn scope_expansion_and_exact_ids() {
        let parent = Scope::parse(&scope()).unwrap();
        let mut v = scope();
        v["resources"] = json!(["repo-a"]);
        let child = Scope::parse(&v).unwrap();
        assert!(child.narrows(&parent));
        assert!(!parent.narrows(&child));
        for resource in ["repo-a-other", "repo-a:prod"] {
            assert!(child.check(&json!({"action_type":"code.merge","resource_id":resource,"task_ids":["T1"],"environment":"sandbox"})).is_err());
        }
    }
    #[test]
    fn duplicate_constraints_conjoin() {
        let mut v = scope();
        v["constraints"] = json!([
            {"type":"set","field":"resource_id","values":["repo-a"]},
            {"type":"set","field":"resource_id","values":["repo-b"]}]);
        assert_eq!(Scope::parse(&v), Err(Error::Scope));
    }
    #[test]
    fn evidence_cannot_be_removed_or_weakened() {
        let mut v = scope();
        v["constraints"] = json!([{"type":"required_evidence","evidence_type":"qa","trust_classes":["first_party_observed"]}]);
        let parent = Scope::parse(&v).unwrap();
        assert!(!Scope::parse(&scope()).unwrap().narrows(&parent));
        v["constraints"][0]["trust_classes"] = json!(["agent_asserted", "first_party_observed"]);
        assert!(!Scope::parse(&v).unwrap().narrows(&parent));
    }
    fn iam_scope(principals: Value, permissions: Value, resources: Value) -> Value {
        json!({
            "actions":["iam.role.grant"],
            "resources":["deployer"],
            "tasks":["T-IAM"],
            "environments":["sandbox"],
            "constraints":[{
                "type":"iam_grant",
                "role_arns":["arn:aws:iam::123456789012:role/deployer"],
                "principal_arns":principals,
                "permissions":permissions,
                "resource_arns":resources
            }]
        })
    }
    #[test]
    fn iam_grant_scope_checks_role_beneficiary_permissions_and_resources() {
        let parent = Scope::parse(&iam_scope(
            json!([
                "arn:aws:iam::123456789012:user/agent-a",
                "arn:aws:iam::123456789012:user/agent-b"
            ]),
            json!(["s3:Get*", "s3:PutObject"]),
            json!(["arn:aws:s3:::bucket/*"]),
        ))
        .unwrap();
        let child = Scope::parse(&iam_scope(
            json!(["arn:aws:iam::123456789012:user/agent-a"]),
            json!(["s3:GetObject"]),
            json!(["arn:aws:s3:::bucket/release.tar"]),
        ))
        .unwrap();
        assert!(child.narrows(&parent));
        let facts = json!({
            "action_type":"iam.role.grant","resource_id":"deployer","environment":"sandbox",
            "task_ids":["T-IAM"],"iam_role_arn":"arn:aws:iam::123456789012:role/deployer",
            "iam_principal_arn":"arn:aws:iam::123456789012:user/agent-a",
            "iam_permissions":["s3:GetObject"],"iam_resource_arns":["arn:aws:s3:::bucket/release.tar"]
        });
        child.check(&facts).unwrap();
        let mut altered = facts.clone();
        altered["iam_principal_arn"] = json!("arn:aws:iam::123456789012:user/agent-c");
        assert_eq!(child.check(&altered), Err(Error::Scope));
        let mut altered = facts.clone();
        altered["iam_permissions"] = json!(["s3:DeleteObject"]);
        assert_eq!(child.check(&altered), Err(Error::Scope));
        let mut altered = facts;
        altered["iam_resource_arns"] = json!(["arn:aws:s3:::bucket/private/key"]);
        assert_eq!(child.check(&altered), Err(Error::Scope));
    }
    #[test]
    fn iam_scope_requires_bounded_action_specific_constraints() {
        let mut invalid = iam_scope(
            json!(["arn:aws:iam::123456789012:user/agent"]),
            json!(["s3:GetObject"]),
            json!(["arn:aws:s3:::bucket/key"]),
        );
        invalid["constraints"] = json!([]);
        assert_eq!(Scope::parse(&invalid), Err(Error::Scope));
    }
    #[test]
    fn iam_role_and_beneficiary_cannot_be_wildcarded() {
        let mut invalid = iam_scope(
            json!(["arn:aws:iam::123456789012:user/agent"]),
            json!(["s3:GetObject"]),
            json!(["arn:aws:s3:::bucket/key"]),
        );
        invalid["constraints"][0]["principal_arns"] = json!(["arn:aws:iam::123456789012:user/*"]);
        assert_eq!(Scope::parse(&invalid), Err(Error::Scope));
        invalid["constraints"][0]["principal_arns"] =
            json!(["arn:aws:iam::123456789012:user/agent"]);
        invalid["constraints"][0]["role_arns"] = json!(["arn:aws:iam::123456789012:role/*"]);
        assert_eq!(Scope::parse(&invalid), Err(Error::Scope));
    }
    #[test]
    fn integer_ranges_and_unsupported_money() {
        let mut v = scope();
        v["constraints"] =
            json!([{"type":"integer_range","field":"mutation_count","minimum":1,"maximum":3}]);
        let parent = Scope::parse(&v).unwrap();
        v["constraints"][0]["maximum"] = json!(4);
        assert!(!Scope::parse(&v).unwrap().narrows(&parent));
        v["constraints"][0]["field"] = json!("spend_minor_units");
        assert_eq!(Scope::parse(&v), Err(Error::Unsupported));
    }
    #[test]
    fn randomized_finite_sets_are_monotone() {
        for parent_mask in 1u32..64 {
            for child_mask in 1u32..64 {
                let mut p = scope();
                let mut c = scope();
                p["resources"] = json!(
                    (0..6)
                        .filter(|i| parent_mask & (1 << i) != 0)
                        .map(|i| format!("r{i}"))
                        .collect::<Vec<_>>()
                );
                c["resources"] = json!(
                    (0..6)
                        .filter(|i| child_mask & (1 << i) != 0)
                        .map(|i| format!("r{i}"))
                        .collect::<Vec<_>>()
                );
                assert_eq!(
                    Scope::parse(&c)
                        .unwrap()
                        .narrows(&Scope::parse(&p).unwrap()),
                    child_mask & !parent_mask == 0
                );
            }
        }
    }
    #[test]
    fn creation_cannot_narrow_from_promotion_rollback_or_deletion_authority() {
        let mut child=scope();child["actions"]=json!(["deploy.create"]);
        let child=Scope::parse(&child).unwrap();
        for action in ["deploy.promote","deploy.rollback","cloud.resource.delete"] {
            let mut parent=scope();parent["actions"]=json!([action]);
            assert!(!child.narrows(&Scope::parse(&parent).unwrap()));
        }
    }

    fn secret_scope()->Value {json!({"actions":["secret.read"],"resources":["secret-resource"],"tasks":["ticket-a"],"environments":["sandbox"],"constraints":[{"type":"secret_read","purposes":["ticket-context"],"version_ids":["version-a"],"recipient_principal_ids":["agent-a"]}]})}
    fn secret_facts()->Value {json!({"action_type":"secret.read","resource_id":"secret-resource","task_ids":["ticket-a"],"environment":"sandbox","secret_purpose":"ticket-context","secret_version":"version-a","secret_recipient":"agent-a"})}
    #[test]fn secret_read_requires_all_finite_purpose_version_recipient_limits(){let mut value=secret_scope();value["constraints"]=json!([]);assert!(Scope::parse(&value).is_err());for field in ["purposes","version_ids","recipient_principal_ids"]{let mut v=secret_scope();v["constraints"][0][field]=json!([]);assert!(Scope::parse(&v).is_err(),"{field}");}}
    #[test]fn secret_read_checks_each_exact_fact_without_inventing_defaults(){let scope=Scope::parse(&secret_scope()).unwrap();scope.check(&secret_facts()).unwrap();for field in ["secret_purpose","secret_version","secret_recipient"]{let mut f=secret_facts();f[field]=json!("different");assert!(scope.check(&f).is_err());f.as_object_mut().unwrap().remove(field);assert!(scope.check(&f).is_err());}}
    #[test]fn secret_read_children_cannot_expand_any_purpose_version_or_recipient(){let parent=Scope::parse(&secret_scope()).unwrap();for field in ["purposes","version_ids","recipient_principal_ids"]{let mut child=secret_scope();child["constraints"][0][field].as_array_mut().unwrap().push(json!("other"));assert!(!Scope::parse(&child).unwrap().narrows(&parent));}}
    #[test]fn secret_read_intersection_and_serialization_preserve_all_limits(){let mut v=secret_scope();let other=json!({"type":"secret_read","purposes":["ticket-context","other-purpose"],"version_ids":["version-a","other-version"],"recipient_principal_ids":["agent-a","other-agent"]});v["constraints"].as_array_mut().unwrap().push(other);let scope=Scope::parse(&v).unwrap();let restored=Scope::parse(&scope.value()).unwrap();assert_eq!(scope,restored);assert_eq!(restored.value()["constraints"].as_array().unwrap().len(),1);restored.check(&secret_facts()).unwrap();}
    #[test]fn unrelated_authority_cannot_narrow_into_secret_reads(){let child=Scope::parse(&secret_scope()).unwrap();for action in ["deploy.create","cloud.resource.delete","code.merge","local.conformance"]{let mut p=scope();p["actions"]=json!([action]);assert!(!child.narrows(&Scope::parse(&p).unwrap()));}}

}
