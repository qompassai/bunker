//! Adds the per-cache artifact retention policy (audit A3).
//!
//! `artifact_retention_keep_last` keeps that many newest
//! versions of each artifact name; `artifact_retention_max_age_
//! seconds` prunes artifacts recorded longer ago than that.
//! Both are nullable: a NULL column inherits the server-wide
//! default from the `[artifacts]` configuration, and an
//! explicit 0 disables that dimension for the cache — the same
//! shape the object retention period already uses.

use sea_orm_migration::prelude::*;

use crate::database::entity::cache::*;

pub struct Migration;

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20261208_000004_add_cache_artifact_retention"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // One alter per column: SQLite accepts a single alter
        // option per statement (sea-query panics otherwise).
        for column in [
            Column::ArtifactRetentionKeepLast,
            Column::ArtifactRetentionMaxAgeSeconds,
        ] {
            manager
                .alter_table(
                    Table::alter()
                        .table(Entity)
                        .add_column(ColumnDef::new(column).integer().null())
                        .to_owned(),
                )
                .await?;
        }

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for column in [
            Column::ArtifactRetentionKeepLast,
            Column::ArtifactRetentionMaxAgeSeconds,
        ] {
            manager
                .alter_table(
                    Table::alter()
                        .table(Entity)
                        .drop_column(column)
                        .to_owned(),
                )
                .await?;
        }

        Ok(())
    }
}
