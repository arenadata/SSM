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
package org.smartdata.server.engine;

import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;
import org.smartdata.exception.NotFoundException;
import org.smartdata.exception.StateTransitionException;
import org.smartdata.metastore.MetaStore;
import org.smartdata.metastore.dao.ClusterDao;
import org.smartdata.metastore.dao.Searchable;
import org.smartdata.metastore.dao.SearchableService;
import org.smartdata.metastore.model.SearchResult;
import org.smartdata.metastore.queries.PageRequest;
import org.smartdata.metastore.queries.sort.ClusterSortField;
import org.smartdata.model.ClusterInfo;
import org.smartdata.model.ClusterStatus;
import org.smartdata.model.request.ClusterSearchRequest;
import org.smartdata.security.SmartPrincipalManager;
import org.smartdata.server.engine.audit.AuditService;
import org.smartdata.server.engine.audit.Auditable;
import org.smartdata.server.engine.audit.aspect.Audit;
import org.smartdata.server.engine.audit.aspect.AuditId;
import org.smartdata.server.engine.audit.aspect.ReturnsAuditId;
import org.springframework.dao.DuplicateKeyException;

import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.smartdata.metastore.utils.MetaStoreUtils.logAndBuildMetastoreException;
import static org.smartdata.model.audit.UserActivityObject.CLUSTER;
import static org.smartdata.model.audit.UserActivityOperation.CREATE;
import static org.smartdata.model.audit.UserActivityOperation.DELETE;
import static org.smartdata.model.audit.UserActivityOperation.UPDATE;

/**
 * Manages the target clusters of the replication policies.
 */
@Slf4j
public class ClusterManager implements Auditable {
  private final ClusterDao clusterDao;
  private final AuditService auditService;
  private final SmartPrincipalManager principalManager;
  private final Searchable<ClusterSearchRequest, ClusterInfo, ClusterSortField> searchService;
  private final Clock clock;
  private final List<ClusterListener> listeners;

  public ClusterManager(
      MetaStore metaStore,
      AuditService auditService,
      SmartPrincipalManager principalManager) {
    this(metaStore.clusterDao(), auditService, principalManager, Clock.systemUTC());
  }

  public ClusterManager(
      ClusterDao clusterDao,
      AuditService auditService,
      SmartPrincipalManager principalManager,
      Clock clock) {
    this.clusterDao = clusterDao;
    this.auditService = auditService;
    this.principalManager = principalManager;
    this.searchService = new SearchableService<>(clusterDao, "clusters");
    this.clock = clock;
    this.listeners = new CopyOnWriteArrayList<>();
  }

  public void addListener(ClusterListener listener) {
    listeners.add(listener);
  }

  public SearchResult<ClusterInfo> search(
      ClusterSearchRequest searchRequest,
      PageRequest<ClusterSortField> pageRequest) throws IOException {
    return searchService.search(searchRequest, pageRequest);
  }

  public ClusterInfo getCluster(long id) throws IOException {
    return executeDbOperation(() -> clusterDao.getById(id), "Error fetching cluster " + id)
        .orElseThrow(() -> NotFoundException.forIdentifiableEntity("Cluster", id));
  }

  /**
   * Fetches the cluster and locks it until the end of the current transaction,
   * so that the cluster can't be modified or completed concurrently.
   * Should be called in the transaction.
   */
  public ClusterInfo getClusterForUpdate(long id) throws IOException {
    return executeDbOperation(
        () -> clusterDao.getByIdForUpdate(id), "Error fetching cluster " + id)
        .orElseThrow(() -> NotFoundException.forIdentifiableEntity("Cluster", id));
  }

  /**
   * Creates the cluster in the {@link ClusterStatus#ACTIVE} status.
   *
   * @param cluster cluster settings: name, HDFS URI, Hive Thrift URI and HDFS nameservice.
   *                The rest of the fields are ignored.
   */
  public ClusterInfo createCluster(ClusterInfo cluster) throws IOException {
    return getCluster(insertCluster(cluster));
  }

  @ReturnsAuditId
  @Audit(objectType = CLUSTER, operation = CREATE, transactional = true)
  private long insertCluster(ClusterInfo cluster) throws IOException {
    Instant now = clock.instant();
    ClusterInfo newCluster = withValidatedSettings(
        ClusterInfo.builder()
            .status(ClusterStatus.ACTIVE)
            .createTime(now)
            .updateTime(now)
            .build(),
        cluster);

    return executeDbOperation(
        () -> clusterDao.insert(newCluster),
        "Error creating cluster " + newCluster.getName());
  }

  /**
   * Updates settings of the cluster, which isn't {@link ClusterStatus#COMPLETED completed}.
   *
   * @param cluster new cluster settings: name, HDFS URI, Hive Thrift URI and HDFS nameservice.
   *                The rest of the fields are ignored.
   */
  @Audit(objectType = CLUSTER, operation = UPDATE, transactional = true)
  public ClusterInfo updateCluster(@AuditId long id, ClusterInfo cluster) throws IOException {
    // the lock prevents concurrent completion of the cluster and changes of its policies,
    // which are checked by the listeners
    ClusterInfo oldCluster = getClusterForUpdate(id);
    if (oldCluster.getStatus() == ClusterStatus.COMPLETED) {
      throw new StateTransitionException("Completed cluster can't be updated: " + id);
    }

    ClusterInfo updatedCluster = withValidatedSettings(oldCluster, cluster)
        .toBuilder()
        .updateTime(clock.instant())
        .build();
    for (ClusterListener listener : listeners) {
      listener.beforeClusterUpdate(oldCluster, updatedCluster);
    }

    boolean updated = executeDbOperation(
        () -> clusterDao.updateSettings(updatedCluster, ClusterStatus.ACTIVE),
        "Error updating cluster " + id);
    if (!updated) {
      throw new StateTransitionException("Completed cluster can't be updated: " + id);
    }
    return updatedCluster;
  }

  /**
   * Decommissions the cluster, after which it can't be used or modified anymore.
   */
  @Audit(objectType = CLUSTER, operation = DELETE, transactional = true)
  public void completeCluster(@AuditId long id) throws IOException {
    // the lock prevents creating new policies of the cluster until the completion is committed
    ClusterInfo cluster = getClusterForUpdate(id);
    if (cluster.getStatus() == ClusterStatus.COMPLETED) {
      throw StateTransitionException.forCluster(cluster.getStatus(), ClusterStatus.COMPLETED);
    }

    for (ClusterListener listener : listeners) {
      listener.beforeClusterComplete(cluster);
    }

    boolean updated = executeDbOperation(
        () -> clusterDao.updateStatus(
            id, ClusterStatus.ACTIVE, ClusterStatus.COMPLETED, clock.instant()),
        "Error completing cluster " + id);
    if (!updated) {
      throw StateTransitionException.forCluster(ClusterStatus.COMPLETED, ClusterStatus.COMPLETED);
    }
  }

  @Override
  public AuditService getAuditService() {
    return auditService;
  }

  @Override
  public SmartPrincipalManager getPrincipalService() {
    return principalManager;
  }

  private ClusterInfo withValidatedSettings(ClusterInfo target, ClusterInfo settings) {
    String name = StringUtils.trimToNull(settings.getName());
    String hdfsUri = StringUtils.trimToNull(settings.getHdfsUri());
    String hiveThriftUri = StringUtils.trimToNull(settings.getHiveThriftUri());
    String hdfsNameservice = StringUtils.trimToNull(settings.getHdfsNameservice());

    if (name == null) {
      throw new IllegalArgumentException("Cluster name can't be empty");
    }
    validateHdfsUri(hdfsUri);
    if (hiveThriftUri != null && hdfsNameservice == null) {
      throw new IllegalArgumentException(
          "HDFS nameservice should be set along with the Hive Thrift URI");
    }

    return target.toBuilder()
        .name(name)
        .hdfsUri(hdfsUri)
        .hiveThriftUri(hiveThriftUri)
        .hdfsNameservice(hdfsNameservice)
        .build();
  }

  private void validateHdfsUri(String hdfsUri) {
    if (hdfsUri == null) {
      throw new IllegalArgumentException("Cluster HDFS URI can't be empty");
    }

    URI uri;
    try {
      uri = new URI(hdfsUri);
    } catch (URISyntaxException exception) {
      throw new IllegalArgumentException("Invalid cluster HDFS URI: " + hdfsUri, exception);
    }
    // without the authority the URI is resolved against the local default file system
    if (uri.getScheme() == null || uri.getAuthority() == null) {
      throw new IllegalArgumentException(
          "Cluster HDFS URI should contain scheme and authority, e.g. hdfs://nameservice: "
              + hdfsUri);
    }
    // the data is replicated to the same paths on the target cluster, as the Hive metadata
    // locations are only updated with the target nameservice
    if (!StringUtils.isEmpty(uri.getPath()) && !uri.getPath().equals("/")) {
      throw new IllegalArgumentException(
          "Cluster HDFS URI shouldn't contain a path: " + hdfsUri);
    }
  }

  private <T> T executeDbOperation(Callable<T> operation, String errorMessage)
      throws IOException {
    try {
      return operation.call();
    } catch (DuplicateKeyException exception) {
      throw new IllegalArgumentException("Cluster with the same name already exists", exception);
    } catch (Exception exception) {
      throw logAndBuildMetastoreException(log, errorMessage, exception);
    }
  }
}
