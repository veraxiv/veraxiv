//! Content-addressed single-image manifest parsing, not provenance or permission.
//! A collector must independently establish source/custody/evidence bindings.
use serde_json::Value;

const OCI: &str = "application/vnd.oci.image.manifest.v1+json";
const DOCKER: &str = "application/vnd.docker.distribution.manifest.v2+json";
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestIdentity {
    digest: String,
    config_digest: String,
    layer_digests: Vec<String>,
}
impl ManifestIdentity {
    pub fn digest(&self) -> &str {
        &self.digest
    }
    pub fn config_digest(&self) -> &str {
        &self.config_digest
    }
    pub fn layer_digests(&self) -> &[String] {
        &self.layer_digests
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidManifest;
fn digest(value: &str) -> bool {
    value.len() == 71
        && value.starts_with("sha256:")
        && value[7..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
fn descriptor(value: &Value, allowed: &[&str]) -> Result<String, InvalidManifest> {
    let object = value.as_object().ok_or(InvalidManifest)?;
    let media = object
        .get("mediaType")
        .and_then(Value::as_str)
        .ok_or(InvalidManifest)?;
    let hash = object
        .get("digest")
        .and_then(Value::as_str)
        .filter(|hash| digest(hash))
        .ok_or(InvalidManifest)?;
    let size = object
        .get("size")
        .and_then(Value::as_f64)
        .ok_or(InvalidManifest)?;
    if !allowed.contains(&media)
        || !size.is_finite()
        || size < 0.0
        || size.fract() != 0.0
        || size > 9_007_199_254_740_991.0
    {
        return Err(InvalidManifest);
    }
    Ok(hash.to_owned())
}

/// Hash original bytes, never reserialized JSON: OCI addresses the exact blob.
/// This validates supported image-manifest metadata only. It does not fetch or
/// validate layer/config content, CI attestations, signatures or safe behavior.
pub fn parse_single_image(
    raw: &[u8],
    expected_digest: &str,
    response_media_type: &str,
) -> Result<ManifestIdentity, InvalidManifest> {
    if raw.is_empty()
        || raw.len() > 524_288
        || !digest(expected_digest)
        || veraxiv_crypto::raw_digest(raw) != expected_digest
    {
        return Err(InvalidManifest);
    }
    let media = response_media_type.split(';').next().unwrap_or("").trim();
    if ![OCI, DOCKER].contains(&media) {
        return Err(InvalidManifest);
    }
    let value = veraxiv_crypto::parse(raw).map_err(|_| InvalidManifest)?;
    let object = value.as_object().ok_or(InvalidManifest)?;
    if object.get("schemaVersion").and_then(Value::as_f64) != Some(2.0)
        || object.contains_key("manifests")
        || object.contains_key("artifactType")
        || object.contains_key("subject")
        || object
            .get("mediaType")
            .is_some_and(|value| value.as_str() != Some(media))
    {
        return Err(InvalidManifest);
    }
    let config_types = if media == OCI {
        &["application/vnd.oci.image.config.v1+json"][..]
    } else {
        &["application/vnd.docker.container.image.v1+json"][..]
    };
    let layers_types = if media == OCI {
        &[
            "application/vnd.oci.image.layer.v1.tar",
            "application/vnd.oci.image.layer.v1.tar+gzip",
            "application/vnd.oci.image.layer.v1.tar+zstd",
            "application/vnd.oci.image.layer.nondistributable.v1.tar",
            "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip",
        ][..]
    } else {
        &[
            "application/vnd.docker.image.rootfs.diff.tar.gzip",
            "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip",
        ][..]
    };
    let config = descriptor(object.get("config").ok_or(InvalidManifest)?, config_types)?;
    let layers = object
        .get("layers")
        .and_then(Value::as_array)
        .filter(|layers| layers.len() <= 256)
        .ok_or(InvalidManifest)?;
    let layers = layers
        .iter()
        .map(|layer| descriptor(layer, layers_types))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ManifestIdentity {
        digest: expected_digest.to_owned(),
        config_digest: config,
        layer_digests: layers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn fixture() -> Value {
        json!({"schemaVersion":2,"mediaType":OCI,"config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":format!("sha256:{}","a".repeat(64)),"size":100},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":format!("sha256:{}","b".repeat(64)),"size":200}]})
    }
    fn check(value: &Value) -> Result<ManifestIdentity, InvalidManifest> {
        let raw = serde_json::to_vec(value).unwrap();
        parse_single_image(&raw, &veraxiv_crypto::raw_digest(&raw), OCI)
    }
    #[test]
    fn exact_blob_and_supported_descriptors_project_identity() {
        let parsed = check(&fixture()).unwrap();
        assert_eq!(parsed.config_digest(), format!("sha256:{}", "a".repeat(64)));
        assert_eq!(parsed.layer_digests().len(), 1);
    }
    #[test]
    fn whitespace_change_requires_a_different_exact_content_digest() {
        let raw = serde_json::to_vec(&fixture()).unwrap();
        let hash = veraxiv_crypto::raw_digest(&raw);
        let mut changed = raw.clone();
        changed.push(b'\n');
        assert!(parse_single_image(&changed, &hash, OCI).is_err());
        assert!(parse_single_image(&changed, &veraxiv_crypto::raw_digest(&changed), OCI).is_ok());
    }
    #[test]
    fn indices_artifacts_and_cross_media_types_do_not_become_single_images() {
        for key in ["manifests", "artifactType", "subject"] {
            let mut value = fixture();
            value[key] = json!([]);
            assert!(check(&value).is_err());
        }
        let raw = serde_json::to_vec(&fixture()).unwrap();
        for media in [
            "application/vnd.oci.image.index.v1+json",
            DOCKER,
            "application/json",
        ] {
            assert!(parse_single_image(&raw, &veraxiv_crypto::raw_digest(&raw), media).is_err());
        }
    }
    #[test]
    fn malformed_descriptors_and_unbounded_layers_refuse() {
        for size in [json!(-1), json!(1.5), json!(9_007_199_254_740_992u64)] {
            let mut value = fixture();
            value["config"]["size"] = size;
            assert!(check(&value).is_err());
        }
        let mut value = fixture();
        value["layers"] = json!(vec![value["layers"][0].clone(); 257]);
        assert!(check(&value).is_err());
        let mut value = fixture();
        value["config"]["mediaType"] = json!("application/octet-stream");
        assert!(check(&value).is_err());
    }
    #[test]
    fn duplicate_keys_trailing_data_and_oversized_bytes_refuse() {
        let raw = serde_json::to_vec(&fixture()).unwrap();
        let duplicate =
            String::from_utf8(raw.clone())
                .unwrap()
                .replacen('{', "{\"schemaVersion\":2,", 1);
        for raw in [
            duplicate.into_bytes(),
            [raw, b"{}".to_vec()].concat(),
            vec![b' '; 524_289],
        ] {
            assert!(parse_single_image(&raw, &veraxiv_crypto::raw_digest(&raw), OCI).is_err());
        }
    }
}
