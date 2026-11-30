use crate::Subject;

/// A committed change to a user's role or direct-permission assignments.
/// Laravel defers listeners until the outer database transaction commits.
#[derive(Debug, Clone, laravel::event::Event)]
pub struct AssignmentChanged<K = i64> {
    pub subject: Subject,
    /// `role_id` or `permission_id`.
    pub relation: &'static str,
    pub attached: Vec<K>,
    pub detached: Vec<K>,
}

macro_rules! assignment_event {
    ($name:ident) => {
        #[derive(Debug, Clone, laravel::event::Event)]
        pub struct $name<K = i64> {
            pub subject: Subject,
            pub ids: Vec<K>,
        }
    };
}

assignment_event!(RoleAttached);
assignment_event!(RoleDetached);
assignment_event!(PermissionAttached);
assignment_event!(PermissionDetached);

pub(crate) async fn changed<K: Clone + Send + Sync + 'static>(
    subject: Subject,
    relation: &'static str,
    attached: Vec<K>,
    detached: Vec<K>,
) -> crate::Result<()> {
    if attached.is_empty() && detached.is_empty() {
        return Ok(());
    }
    if !detached.is_empty() {
        if relation == "role_id" {
            RoleDetached {
                subject: subject.clone(),
                ids: detached.clone(),
            }
            .dispatch()
            .await?;
        } else {
            PermissionDetached {
                subject: subject.clone(),
                ids: detached.clone(),
            }
            .dispatch()
            .await?;
        }
    }
    if !attached.is_empty() {
        if relation == "role_id" {
            RoleAttached {
                subject: subject.clone(),
                ids: attached.clone(),
            }
            .dispatch()
            .await?;
        } else {
            PermissionAttached {
                subject: subject.clone(),
                ids: attached.clone(),
            }
            .dispatch()
            .await?;
        }
    }
    AssignmentChanged {
        subject,
        relation,
        attached,
        detached,
    }
    .dispatch()
    .await
}
