databaseChangeLog = {
  // Pull in the plugin's own migrations
  //include file: 'classpath:rbac/access-policy-domain.groovy'


  // Test app domain tables
  changeSet(author: 'test', id: 'test-app-1') {
    createTable(tableName: 'test_resource') {
      column(name: 'tr_id', type: 'VARCHAR(36)') {
        constraints(nullable: false, primaryKey: true, primaryKeyName: 'test_resourcePK')
      }
      column(name: 'version', type: 'BIGINT') {
        constraints(nullable: false)
      }
      column(name: 'tr_name', type: 'VARCHAR(255)') {
        constraints(nullable: false)
      }
    }
  }

  changeSet(author: 'test', id: 'test-app-2') {
    createTable(tableName: 'test_owned_resource') {
      column(name: 'tor_id', type: 'VARCHAR(36)') {
        constraints(nullable: false, primaryKey: true, primaryKeyName: 'test_owned_resourcePK')
      }
      column(name: 'version', type: 'BIGINT') {
        constraints(nullable: false)
      }
      column(name: 'tor_name', type: 'VARCHAR(255)') {
        constraints(nullable: false)
      }
      column(name: 'tor_owner_fk', type: 'VARCHAR(36)') {
        constraints(nullable: false)
      }
    }
  }

  changeSet(author: 'test', id: 'test-app-3') {
    addForeignKeyConstraint(
      baseTableName: 'test_owned_resource',
      baseColumnNames: 'tor_owner_fk',
      referencedTableName: 'test_resource',
      referencedColumnNames: 'tr_id',
      constraintName: 'FK_tor_owner'
    )
  }
}