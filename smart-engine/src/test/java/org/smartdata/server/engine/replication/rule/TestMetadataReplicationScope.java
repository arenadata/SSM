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
import org.smartdata.model.HiveOperation;
import org.smartdata.model.replication.MetadataReplicationSettings;
import org.smartdata.model.replication.ReplicationPolicyInfo;
import org.smartdata.model.replication.ReplicationSource;
import org.smartdata.model.replication.SourceTable;

import java.util.Arrays;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.smartdata.metastore.dao.ReplicationTestData.policy;
import static org.smartdata.server.engine.replication.rule.RuleGenerationTestData.databases;

public class TestMetadataReplicationScope {
  private static final long CLUSTER_ID = 1L;

  @Test
  public void testWholeDatabase() {
    MetadataReplicationScope wholeDb = scope(databases("db1"));
    assertTrue(wholeDb.isWithin(wholeDb));
    assertTrue(scope(tables("clients")).isWithin(wholeDb));
    assertTrue(scope(pattern("c*")).isWithin(wholeDb));
    assertFalse(wholeDb.isWithin(scope(tables("clients"))));
    assertFalse(wholeDb.isWithin(scope(pattern("*"))));
  }

  @Test
  public void testExactTables() {
    MetadataReplicationScope clientsAndSales = scope(tables("clients", "sales"));
    assertTrue(scope(tables("sales")).isWithin(clientsAndSales));
    assertFalse(clientsAndSales.isWithin(scope(tables("sales"))));
    assertFalse(scope(pattern("sales")).isWithin(clientsAndSales));
    // the tables of other databases don't matter
    assertTrue(scope(ReplicationSource.builder()
        .databases(List.of("db1", "db2"))
        .tables(List.of(SourceTable.of("db1", "sales"), SourceTable.of("db2", "clients")))
        .build()).isWithin(scope(tables("sales"))));
  }

  @Test
  public void testTableNamePattern() {
    MetadataReplicationScope salesPattern = scope(pattern("sal*"));
    assertTrue(salesPattern.isWithin(scope(pattern("sal*"))));
    assertTrue(scope(tables("sales", "salaries")).isWithin(salesPattern));
    assertFalse(scope(tables("sales", "clients")).isWithin(salesPattern));
    assertFalse(scope(pattern("sales*")).isWithin(salesPattern));
  }

  @Test
  public void testEvents() {
    MetadataReplicationScope allEvents = scope(databases("db1"));
    MetadataReplicationScope create = withEvents(EnumSet.of(HiveOperation.CREATE));
    assertTrue(create.isWithin(allEvents));
    assertFalse(allEvents.isWithin(create));
    assertTrue(withEvents(Collections.emptySet()).isWithin(allEvents));
    assertTrue(allEvents.isWithin(withEvents(EnumSet.copyOf(HiveOperation.FILTERABLE_OPERATIONS))));

    MetadataReplicationScope createAndDrop =
        withEvents(EnumSet.of(HiveOperation.CREATE, HiveOperation.DROP));
    assertTrue(create.isWithin(createAndDrop));
    assertFalse(createAndDrop.isWithin(create));
  }

  @Test
  public void testTargetCluster() {
    MetadataReplicationScope otherTarget = MetadataReplicationScope.of(
        policy("sales", CLUSTER_ID + 1, "db1").build(), "db1");
    assertFalse(otherTarget.isWithin(scope(databases("db1"))));
  }

  private static ReplicationSource tables(String... tableNames) {
    return RuleGenerationTestData.tables(List.of("db1"), Arrays.stream(tableNames)
        .map(tableName -> SourceTable.of("db1", tableName))
        .toArray(SourceTable[]::new));
  }

  private static ReplicationSource pattern(String tableNamePattern) {
    return databases("db1").toBuilder().tableNameRegex(tableNamePattern).build();
  }

  private static MetadataReplicationScope scope(ReplicationSource source) {
    return MetadataReplicationScope.of(
        policy("sales", CLUSTER_ID, "db1").source(source).build(), "db1");
  }

  private static MetadataReplicationScope withEvents(Set<HiveOperation> events) {
    ReplicationPolicyInfo policy = policy("sales", CLUSTER_ID, "db1")
        .metadataReplication(MetadataReplicationSettings.builder()
            .enabled(true)
            .events(events)
            .build())
        .build();
    return MetadataReplicationScope.of(policy, "db1");
  }
}
