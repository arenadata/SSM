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

import lombok.RequiredArgsConstructor;
import org.smartdata.hive.catalog.HiveDatabaseInfo;
import org.smartdata.hive.catalog.HivePartitionInfo;
import org.smartdata.hive.catalog.HiveTableInfo;
import org.smartdata.metastore.dao.HiveDatabaseDao;
import org.smartdata.metastore.dao.HivePartitionDao;
import org.smartdata.metastore.dao.HiveTableDao;

import java.util.Collection;
import java.util.List;

/**
 * Provides the source Hive entities from the SSM copy of the Hive catalog.
 */
@RequiredArgsConstructor
public class MetastoreReplicationSourceCatalog implements ReplicationSourceCatalog {
  private final HiveDatabaseDao databaseDao;
  private final HiveTableDao tableDao;
  private final HivePartitionDao partitionDao;

  @Override
  public List<HiveDatabaseInfo> getDatabases(Collection<String> dbNames) {
    return databaseDao.getByNames(dbNames);
  }

  @Override
  public List<HiveTableInfo> getTables(
      Collection<String> dbNames, Collection<String> tableNames) {
    return tableDao.getByNames(dbNames, tableNames);
  }

  @Override
  public List<HivePartitionInfo> getPartitionsOutsideTables(
      Collection<String> dbNames, Collection<String> tableNames) {
    return partitionDao.getLocatedOutsideTables(dbNames, tableNames);
  }
}
