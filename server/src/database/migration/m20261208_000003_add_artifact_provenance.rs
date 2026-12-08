//! Adds artifact provenance and pinning (audit A4 / A3).
//!
//! Provenance is the link from a recorded artifact back to the
//! build that produced it: the derivation path, the store path
//! it was built to, and the system it was built for. All three
//! are nullable — an upload that declares no provenance records
//! none, and pre-existing rows read as provenance-free.
//!
//! `pinned` is the retention exemption an operator sets on an
//! artifact version (audit A3): garbage collection's retention
//! pass never prunes a pinned artifact. It defaults to false so
//! every pre-existing row is unpinned, the state uploads have
//! always effectively been in.

use sea_orm_migration::prelude::*;

use crate::database::entity::artifact::*;

pub struct Migration;

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20261208_000003_add_artifact_provenance"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // One alter per column: SQLite accepts a single alter
        // option per statement (sea-query panics otherwise).
        // Each ColumnDef is built inline in its alter chain —
        // sea-query's ColumnDef builders borrow the definition,
        // so collecting them first would not compile.
        manager
            .alter_table(
                Table::alter()
                    .table(Entity)
                    .add_column(ColumnDef::new(Column::ProvenanceDrvPath).string().null())
                    .to_owned(),
            )
            .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(Entity)
                    .add_column(ColumnDef::new(Column::ProvenanceStorePath).string().null())
                    .to_owned(),
            )
            .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(Entity)
                    .add_column(ColumnDef::new(Column::ProvenanceSystem).string().null())
                    .to_owned(),
            )
            .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(Entity)
                    .add_column(
                        ColumnDef::new(Column::Pinned)
                            .boolean()
                            .not_null()
                            .default(false),
                    )
                    .to_owned(),
            )
            .await?;

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for column in [
            Column::ProvenanceDrvPath,
            Column::ProvenanceStorePath,
            Column::ProvenanceSystem,
            Column::Pinned,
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
