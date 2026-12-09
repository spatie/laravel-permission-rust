pub async fn migrate(tx: &mut laravel::db::Transaction<'_>) -> laravel::Result<()> {
    spatie_permission::migrate_for::<spatie_permission::TeamRole>(tx).await
}
