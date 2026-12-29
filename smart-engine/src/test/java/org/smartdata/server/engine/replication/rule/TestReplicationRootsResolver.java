/**
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.smartdata.server.engine.replication.rule;

import org.junit.Test;
import org.smartdata.model.replication.ReplicationSource;
import org.smartdata.model.replication.SourceTable;

import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;
import static org.smartdata.server.engine.replication.rule.RuleGenerationTestData.SOURCE_NAMESERVICE;
import static org.smartdata.server.engine.replication.rule.RuleGenerationTestData.databases;
import static org.smartdata.server.engine.replication.rule.RuleGenerationTestData.tables;

public class TestReplicationRootsResolver {
  private final InMemoryReplicationSourceCatalog catalog = new InMemoryReplicationSourceCatalog()
      .database("db1", "hdfs://ns1/warehouse/db1.db/")
      // managed table inside the database location
      .table("db1", "sales", "hdfs://ns1/warehouse/db1.db/sales/")
      .partition("db1", "sales", "year=2024", "hdfs://ns1/archive/sales/2024/")
      // external tables
      .table("db1", "clients", "hdfs://ns1/external/clients/")
      .table("db1", "clients_backup", "hdfs://ns1/external/clients/backup/")
      .table("db1", "orders", "hdfs://ns1/external/orders/")
      // tables outside the source HDFS can't be replicated
      .table("db1", "s3_orders", "s3a://bucket/orders/")
      .table("db1", "remote_orders", "hdfs://ns3/orders/")
      .database("db2", "hdfs://ns1/warehouse/db2.db/")
      .table("db2", "sales", "hdfs://ns1/warehouse/db2.db/sales/");

  private final ReplicationRootsResolver resolver = new ReplicationRootsResolver(catalog);

  @Test
  public void testResolveWholeDatabases() throws Exception {
    // nested locations are merged into their ancestors
    assertEquals(
        List.of("/archive/sales/2024/", "/external/clients/", "/external/orders/",
            "/warehouse/db1.db/", "/warehouse/db2.db/"),
        resolve(databases("db1", "db2")));
  }

  @Test
  public void testResolveSelectedTables() throws Exception {
    ReplicationSource source = tables(List.of("db1", "db2"),
        SourceTable.of("db1", "sales"),
        SourceTable.of("db1", "clients_backup"));

    // database location isn't replicated, if only some of its tables are selected,
    // database without selected tables is replicated entirely
    assertEquals(
        List.of("/archive/sales/2024/", "/external/clients/backup/",
            "/warehouse/db1.db/sales/", "/warehouse/db2.db/"),
        resolve(source));
  }

  @Test
  public void testResolveSameTableNamesInDifferentDatabases() throws Exception {
    ReplicationSource source = tables(List.of("db1", "db2"),
        SourceTable.of("db1", "clients"),
        SourceTable.of("db2", "sales"));

    // db1.sales and its partition aren't selected
    assertEquals(List.of("/external/clients/", "/warehouse/db2.db/sales/"), resolve(source));
  }

  @Test
  public void testResolveTablesMatchingPattern() throws Exception {
    // the database location isn't replicated, if the tables are filtered by the pattern
    assertEquals(List.of("/external/clients/"), resolve(withPattern("clients*")));
    // tables outside the source HDFS are skipped
    assertEquals(List.of("/external/orders/"), resolve(withPattern("*ord?rs")));
    // regex special characters are matched literally
    assertEquals(List.of(), resolve(withPattern("sale.")));
  }

  @Test
  public void testResolveNestedDatabaseLocations() throws Exception {
    catalog.database("db3", "hdfs://ns1/warehouse/db1.db/nested.db/");

    assertEquals(List.of("/warehouse/db1.db/nested.db/", "/warehouse/db2.db/"),
        resolve(databases("db3", "db2")));
    assertEquals(List.of("/archive/sales/2024/", "/external/clients/", "/external/orders/",
            "/warehouse/db1.db/"),
        resolve(databases("db3", "db1")));
  }

  @Test
  public void testDontResolveDefaultDatabaseLocation() throws Exception {
    catalog.database("default", "hdfs://ns1/warehouse/")
        .table("default", "events", "hdfs://ns1/warehouse/events/")
        .partition("default", "events", "year=2024", "hdfs://ns1/archive/events/2024/");

    // the location contains the other databases
    assertEquals(List.of("/archive/events/2024/", "/warehouse/events/"),
        resolve(databases("default")));
    assertEquals(
        List.of("/archive/events/2024/", "/warehouse/db2.db/", "/warehouse/events/"),
        resolve(databases("default", "db2")));
  }

  @Test
  public void testResolveUnknownDatabase() throws Exception {
    assertEquals(List.of(), resolve(databases("unknown")));
  }

  @Test
  public void testMissingSourceNameservice() {
    assertThrows(IllegalArgumentException.class,
        () -> resolver.resolveRoots(databases("db1"), null));
  }

  private List<String> resolve(ReplicationSource source) throws Exception {
    return resolver.resolveRoots(source, SOURCE_NAMESERVICE);
  }

  private static ReplicationSource withPattern(String tableNamePattern) {
    return databases("db1").toBuilder()
        .tableNameRegex(tableNamePattern)
        .build();
  }
}
