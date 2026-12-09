pub async fn migrate(tx: &mut laravel::db::Transaction<'_>) -> laravel::Result<()> {
    tx.schema().create("accounts", |table| {
        table.id();
        table.string("email").unique();
        table.string("password");
        table.remember_token();
        table.boolean("super_admin");
    }).await
}
