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

import org.smartdata.hive.catalog.HiveDatabaseInfo;
import org.smartdata.hive.catalog.HivePartitionInfo;
import org.smartdata.hive.catalog.HiveTableInfo;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Function;
import java.util.stream.Collectors;

class InMemoryReplicationSourceCatalog implements ReplicationSourceCatalog {
  private final Map<String, HiveDatabaseInfo> databases = new HashMap<>();
  private final Map<String, List<HiveTableInfo>> tables = new HashMap<>();
  private final Map<String, List<HivePartitionInfo>> partitions = new HashMap<>();

  InMemoryReplicationSourceCatalog database(String name, String location) {
    databases.put(name, HiveDatabaseInfo.builder()
        .name(name)
        .location(location)
        .build());
    return this;
  }

  InMemoryReplicationSourceCatalog table(String dbName, String name, String location) {
    tables.computeIfAbsent(dbName, db -> new ArrayList<>())
        .add(HiveTableInfo.builder()
            .dbName(dbName)
            .name(name)
            .location(location)
            .build());
    return this;
  }

  InMemoryReplicationSourceCatalog partition(
      String dbName, String tableName, String name, String location) {
    partitions.computeIfAbsent(dbName, db -> new ArrayList<>())
        .add(HivePartitionInfo.builder()
            .dbName(dbName)
            .tableName(tableName)
            .name(name)
            .location(location)
            .build());
    return this;
  }

  @Override
  public List<HiveDatabaseInfo> getDatabases(Collection<String> dbNames) {
    return dbNames.stream()
        .map(databases::get)
        .filter(Objects::nonNull)
        .collect(Collectors.toList());
  }

  @Override
  public List<HiveTableInfo> getTables(
      Collection<String> dbNames, Collection<String> tableNames) {
    return select(tables, dbNames, tableNames, HiveTableInfo::getName);
  }

  @Override
  public List<HivePartitionInfo> getPartitionsOutsideTables(
      Collection<String> dbNames, Collection<String> tableNames) {
    return select(partitions, dbNames, tableNames, HivePartitionInfo::getTableName);
  }

  private static <T> List<T> select(Map<String, List<T>> entitiesByDb,
      Collection<String> dbNames, Collection<String> tableNames, Function<T, String> tableName) {
    return dbNames.stream()
        .flatMap(dbName -> entitiesByDb.getOrDefault(dbName, List.of()).stream())
        .filter(entity -> tableNames.isEmpty() || tableNames.contains(tableName.apply(entity)))
        .collect(Collectors.toList());
  }
}
