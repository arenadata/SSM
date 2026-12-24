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

import org.apache.commons.collections4.CollectionUtils;
import org.smartdata.model.HiveOperation;
import org.smartdata.model.replication.ReplicationPolicyInfo;

import java.util.Set;

import static org.smartdata.server.engine.replication.rule.ReplicationRuleSupport.globToPattern;
import static org.smartdata.server.engine.replication.rule.ReplicationRuleSupport.selectedTables;

/**
 * What the metadata rule of the database replicates: target, tables and events.
 * A launched rule can be continued by the new one from the last handled event only if
 * the new rule replicates nothing skipped by the old one. Otherwise the new rule starts
 * from the beginning, since skipped events aren't replayed.
 */
public class MetadataReplicationScope {
  private final long targetClusterId;
  /** Exact tables, empty if the tables aren't selected by name. */
  private final Set<String> tables;
  private final String tableNamePattern;
  /** Null for all the events. */
  private final Set<HiveOperation> events;

  private MetadataReplicationScope(ReplicationPolicyInfo policy, String dbName) {
    this.targetClusterId = policy.getTargetClusterId();
    this.tables = selectedTables(policy.getSource(), dbName);
    this.tableNamePattern = policy.getSource().getTableNameRegex();
    Set<HiveOperation> policyEvents = policy.getMetadataReplication().getEvents();
    this.events = CollectionUtils.isEmpty(policyEvents)
        || policyEvents.containsAll(HiveOperation.FILTERABLE_OPERATIONS)
        ? null
        : policyEvents;
  }

  public static MetadataReplicationScope of(ReplicationPolicyInfo policy, String dbName) {
    return new MetadataReplicationScope(policy, dbName);
  }

  /**
   * @return true, if this scope replicates nothing beyond the given one
   */
  public boolean isWithin(MetadataReplicationScope other) {
    return targetClusterId == other.targetClusterId
        && other.coversTablesOf(this)
        && (other.events == null || (events != null && other.events.containsAll(events)));
  }

  private boolean coversTablesOf(MetadataReplicationScope other) {
    if (tables.isEmpty() && tableNamePattern == null) {
      return true;
    }
    if (other.tableNamePattern != null) {
      // patterns are compared as is, since one glob covering another is rare
      return other.tableNamePattern.equals(tableNamePattern);
    }
    // the empty set of the other tables is the whole database
    return !other.tables.isEmpty() && other.tables.stream().allMatch(this::selectsTable);
  }

  private boolean selectsTable(String tableName) {
    return tables.contains(tableName)
        || (tableNamePattern != null
            && globToPattern(tableNamePattern).matcher(tableName).matches());
  }
}
