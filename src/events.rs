use crate::Subject;

/// A committed change to a user's role or direct-permission assignments.
/// Laravel defers listeners until the outer database transaction commits.
#[derive(Debug, Clone, laravel::event::Event)]
pub struct AssignmentChanged<K = i64> {
    /// User or role identity whose assignments changed.
    pub subject: Subject,
    /// `role_id` or `permission_id`.
    pub relation: &'static str,
    /// Newly attached keys, excluding unchanged assignments.
    pub attached: Vec<K>,
    /// Removed keys, excluding unchanged assignments.
    pub detached: Vec<K>,
}

macro_rules! assignment_event {
    ($name:ident, $description:literal) => {
        #[doc = $description]
        #[derive(Debug, Clone, laravel::event::Event)]
        pub struct $name<K = i64> {
            /// User or role identity whose assignments changed.
            pub subject: Subject,
            /// Keys affected by this committed change.
            pub ids: Vec<K>,
        }
    };
}

assignment_event!(
    RoleAttached,
    "Roles attached to a user after transaction commit."
);
assignment_event!(
    RoleDetached,
    "Roles detached from a user after transaction commit."
);
assignment_event!(
    PermissionAttached,
    "Direct permissions attached to a user or role after commit."
);
assignment_event!(
    PermissionDetached,
    "Direct permissions detached from a user or role after commit."
);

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
