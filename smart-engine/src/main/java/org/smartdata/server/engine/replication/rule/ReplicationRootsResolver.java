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
import lombok.extern.slf4j.Slf4j;
import org.apache.hadoop.fs.Path;
import org.smartdata.hive.catalog.HivePartitionInfo;
import org.smartdata.hive.catalog.HiveTableInfo;
import org.smartdata.model.replication.ReplicationSource;

import java.io.IOException;
import java.net.URI;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Function;
import java.util.stream.Collectors;

import static org.apache.hadoop.hdfs.protocol.HdfsConstants.HDFS_URI_SCHEME;
import static org.smartdata.utils.PathUtil.addPathSeparator;

/**
 * Resolves the source root directories replicated by the data rules: locations of the source
 * databases, tables and partitions, with nested roots merged into their ancestors, since sync rules
 * with overlapping paths conflict.
 */
@Slf4j
@RequiredArgsConstructor
public class ReplicationRootsResolver {
  private final ReplicationSourceCatalog catalog;

  /**
   * Resolves the non-overlapping root directories of the source entities.
   *
   * @param sourceNameservice nameservice of the source HDFS managed by SSM. Locations
   *                          on other file systems can't be replicated by the sync rules.
   * @return sorted paths of the roots, ending with the path separator
   */
  public List<String> resolveRoots(ReplicationSource source, String sourceNameservice)
      throws IOException {
    if (sourceNameservice == null) {
      throw new IllegalArgumentException("Source HDFS nameservice should be specified");
    }

    List<String> locations = getLocations(new SourceTableSelection(source));
    Set<String> sortedPaths = new TreeSet<>();
    for (String location : locations) {
      toSourcePath(location, sourceNameservice).ifPresent(sortedPaths::add);
    }
    return mergeNestedPaths(sortedPaths);
  }

  private List<String> getLocations(SourceTableSelection selection) throws IOException {
    List<String> locations = new ArrayList<>();
    catalog.getDatabases(selection.getDatabasesWithLocations())
        .forEach(database -> locations.add(database.getLocation()));
    getSelected(selection, catalog::getTables, HiveTableInfo::getDbName, HiveTableInfo::getName)
        .forEach(table -> locations.add(table.getLocation()));
    getSelected(selection, catalog::getPartitionsOutsideTables,
        HivePartitionInfo::getDbName, HivePartitionInfo::getTableName)
        .forEach(partition -> locations.add(partition.getLocation()));
    return locations;
  }

  /**
   * Fetches the entities of the selected tables with two queries: for the databases with all their
   * tables and for the tables selected by name. Names are queried across all the databases, so
   * same-named tables of other databases are filtered out.
   */
  private <T> List<T> getSelected(SourceTableSelection selection, CatalogQuery<T> query,
      Function<T, String> dbName, Function<T, String> tableName) throws IOException {
    List<T> entities = new ArrayList<>(
        query.fetch(selection.getDatabasesWithAllTables(), Collections.emptyList()));
    entities.addAll(query.fetch(
        selection.getDatabasesWithSelectedTables(), selection.getSelectedTableNames()));
    return entities.stream()
        .filter(entity -> selection.isSelected(dbName.apply(entity), tableName.apply(entity)))
        .collect(Collectors.toList());
  }

  private Optional<String> toSourcePath(String location, String sourceNameservice) {
    URI locationUri = new Path(location).toUri();
    if (!HDFS_URI_SCHEME.equals(locationUri.getScheme())
        || !sourceNameservice.equals(locationUri.getAuthority())) {
      log.warn("Location {} is outside the source HDFS {} and won't be replicated",
          location, sourceNameservice);
      return Optional.empty();
    }
    return Optional.of(addPathSeparator(locationUri.getPath()));
  }

  /**
   * Keeps only the topmost paths. Sorted paths ending with the separator place descendants right
   * after their ancestor, so each path is compared only with the last kept one.
   */
  private static List<String> mergeNestedPaths(Set<String> sortedPaths) {
    List<String> roots = new ArrayList<>();
    for (String path : sortedPaths) {
      if (roots.isEmpty() || !path.startsWith(roots.get(roots.size() - 1))) {
        roots.add(path);
      }
    }
    return roots;
  }

  private interface CatalogQuery<T> {
    List<T> fetch(Collection<String> dbNames, Collection<String> tableNames) throws IOException;
  }
}
