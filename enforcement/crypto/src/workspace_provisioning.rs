//! Operator-allocated fresh workspace catalog. Catalog identifiers are neither
//! authenticated human identity nor a capability to install a console root.
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Slot {
    pub tenant_id: String,
    pub organization_id: String,
    pub principal_id: String,
    pub expected_generation: u64,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    pub schema_version: String,
    pub catalog_id: String,
    pub slots: Vec<Slot>,
}
impl Catalog {
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != "1.0"
            || !crate::console_ownership::identifier(&self.catalog_id)
            || self.slots.is_empty()
            || self.slots.len() > 100
        {
            return Err(Error::Schema);
        }
        let mut tenants = std::collections::HashSet::new();
        for slot in &self.slots {
            if ![&slot.tenant_id, &slot.organization_id, &slot.principal_id]
                .iter()
                .all(|value| crate::console_ownership::identifier(value))
                || slot.expected_generation == 0
                || slot.expected_generation >= 9_007_199_254_740_991
                || !tenants.insert(&slot.tenant_id)
            {
                return Err(Error::Schema);
            }
        }
        Ok(())
    }
    pub fn admit(&self, request: &crate::console_root_witness::Request) -> Result<&Slot> {
        self.validate()?;
        request.validate()?;
        let slot = self
            .slots
            .iter()
            .find(|slot| slot.tenant_id == request.tenant_id)
            .ok_or(Error::Trust)?;
        if slot.principal_id != request.principal_id
            || slot.expected_generation != request.expected_generation
        {
            return Err(Error::Trust);
        }
        Ok(slot)
    }
}
pub fn parse_catalog(raw: &[u8]) -> Result<Catalog> {
    if raw.len() > 65536 {
        return Err(Error::Limit);
    }
    let catalog: Catalog = serde_json::from_value(crate::parse(raw)?).map_err(|_| Error::Schema)?;
    catalog.validate()?;
    Ok(catalog)
}
