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

import org.smartdata.model.replication.ReplicationSource;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Pattern;

import static org.smartdata.server.engine.replication.rule.ReplicationRuleSupport.selectedTables;

/**
 * Tables of the replication source, grouped to fetch them with a fixed number of catalog queries
 * regardless of the number of databases.
 */
class SourceTableSelection {
  private static final String DEFAULT_DATABASE_NAME = "default";

  private final Map<String, Set<String>> selectedTablesByDb;
  private final Pattern tableNamePattern;

  SourceTableSelection(ReplicationSource source) {
    this.selectedTablesByDb = new TreeMap<>();
    source.getDatabases()
        .forEach(dbName -> selectedTablesByDb.put(dbName, selectedTables(source, dbName)));
    this.tableNamePattern = Optional.ofNullable(source.getTableNameRegex())
        .map(ReplicationRuleSupport::globToPattern)
        .orElse(null);
  }

  /**
   * Databases replicated along with their own locations: the whole databases, except the default
   * one. It's located in the warehouse root, which also contains the other databases.
   */
  List<String> getDatabasesWithLocations() {
    List<String> dbNames = new ArrayList<>();
    selectedTablesByDb.forEach((dbName, selectedTables) -> {
      if (isWholeDatabase(selectedTables) && !DEFAULT_DATABASE_NAME.equals(dbName)) {
        dbNames.add(dbName);
      }
    });
    return dbNames;
  }

  /**
   * Databases whose tables are all fetched to select them: the whole databases, or all the
   * databases if the tables are matched by the pattern.
   */
  List<String> getDatabasesWithAllTables() {
    List<String> dbNames = new ArrayList<>();
    selectedTablesByDb.forEach((dbName, selectedTables) -> {
      if (selectedTables.isEmpty() || tableNamePattern != null) {
        dbNames.add(dbName);
      }
    });
    return dbNames;
  }

  /**
   * Databases whose tables are selected only by name.
   */
  List<String> getDatabasesWithSelectedTables() {
    List<String> dbNames = new ArrayList<>();
    selectedTablesByDb.forEach((dbName, selectedTables) -> {
      if (!selectedTables.isEmpty() && tableNamePattern == null) {
        dbNames.add(dbName);
      }
    });
    return dbNames;
  }

  /**
   * Names of the tables selected in any of the {@link #getDatabasesWithSelectedTables()}.
   */
  Set<String> getSelectedTableNames() {
    Set<String> tableNames = new TreeSet<>();
    getDatabasesWithSelectedTables()
        .forEach(dbName -> tableNames.addAll(selectedTablesByDb.get(dbName)));
    return tableNames;
  }

  boolean isSelected(String dbName, String tableName) {
    Set<String> selectedTables = selectedTablesByDb.get(dbName);
    if (selectedTables == null) {
      return false;
    }
    return isWholeDatabase(selectedTables)
        || selectedTables.contains(tableName)
        || (tableNamePattern != null && tableNamePattern.matcher(tableName).matches());
  }

  private boolean isWholeDatabase(Set<String> selectedTables) {
    return selectedTables.isEmpty() && tableNamePattern == null;
  }
}
