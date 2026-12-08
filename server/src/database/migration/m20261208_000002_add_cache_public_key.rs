use sea_orm_migration::prelude::*;

use crate::database::entity::cache::*;

pub struct Migration;

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20261208_000002_add_cache_public_key"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // The cache's classical Ed25519 public key, retained in the
        // database after the private keypair moves to file custody
        // (census S-3). Existing rows are backfilled by the
        // `bunkeradm migrate-cache-keys` tool, which derives the
        // public key from the stored keypair as it moves it; rows
        // whose keypair still lives in the database resolve their
        // public key from the keypair itself.
        manager
            .alter_table(
                Table::alter()
                    .table(Entity)
                    .add_column(ColumnDef::new(Column::PublicKey).string().null())
                    .to_owned(),
            )
            .await?;

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(Entity)
                    .drop_column(Column::PublicKey)
                    .to_owned(),
            )
            .await?;

        Ok(())
    }
}
