pub async fn migrate(tx: &mut laravel::db::Transaction<'_>) -> laravel::Result<()> {
    crate::uuid_models::migrate(tx).await?;
    crate::ulid_models::migrate(tx).await
}
