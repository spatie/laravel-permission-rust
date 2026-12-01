/// Permission-specific failures. Database and cache errors retain Laravel's original error.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// No persisted permission matches the supplied identifier and guard.
    #[error("There is no permission named `{0}` for guard `{1}`.")]
    PermissionDoesNotExist(String, String),
    /// No visible role matches the supplied identifier, guard and team.
    #[error("There is no role named `{0}` for guard `{1}`.")]
    RoleDoesNotExist(String, String),
    /// A model's persisted guard differs from the authorization context.
    #[error("The given guard `{given}` should match `{expected}`.")]
    GuardDoesNotMatch {
        /// The model's guard.
        given: String,
        /// The context's guard.
        expected: String,
    },
    /// A team was supplied while team support is disabled.
    #[error("Teams feature is disabled.")]
    TeamsNotEnabled,
    /// A wildcard contains an empty dot or comma component.
    #[error("Wildcard permission `{0}` is not properly formatted.")]
    WildcardPermissionNotProperlyFormatted(String),
    /// A required string is empty or contains only whitespace.
    #[error("{0} must not be empty.")]
    EmptyField(&'static str),
    /// A role identifier was passed to a permission operation.
    #[error("Expected a permission identifier, not a role.")]
    ExpectedPermission,
    /// A permission identifier was passed to a role operation.
    #[error("Expected a role identifier, not a permission.")]
    ExpectedRole,
    /// Bulk replacement contains a subject from a different team.
    #[error("Sync models must belong to the selected team.")]
    TeamDoesNotMatch,
    /// The console assignment target does not exist.
    #[error("User with ID {0} not found.")]
    UserDoesNotExist(String),
}
