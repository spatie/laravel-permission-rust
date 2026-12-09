pub async fn migrate(tx: &mut laravel::db::Transaction<'_>) -> laravel::Result<()> {
    tx.schema().create("organisations", |table| {
        table.id();
        table.string("name");
        table.boolean("active");
    }).await
}
