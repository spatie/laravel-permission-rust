use crate::{Error, Result};

pub trait Wildcard: std::fmt::Debug + Send + Sync {
    fn validate(&self, permission: &str) -> Result<()>;
    fn implies(&self, assigned: &str, requested: &str) -> Result<bool>;
}

#[derive(Debug, Default)]
pub struct WildcardPermission;

impl Wildcard for WildcardPermission {
    fn validate(&self, permission: &str) -> Result<()> {
        if permission
            .split('.')
            .any(|part| part.split(',').any(|subpart| subpart.trim().is_empty()))
        {
            return Err(Error::WildcardPermissionNotProperlyFormatted(permission.into()).into());
        }
        Ok(())
    }

    fn implies(&self, assigned: &str, requested: &str) -> Result<bool> {
        self.validate(assigned)?;
        self.validate(requested)?;
        let mut requested = requested.split('.');
        for part in assigned.split('.') {
            let Some(target) = requested.next() else {
                return Ok(false);
            };
            if !part
                .split(',')
                .any(|subpart| subpart == "*" || subpart == target)
            {
                return Ok(false);
            }
        }
        Ok(true)
    }
}
