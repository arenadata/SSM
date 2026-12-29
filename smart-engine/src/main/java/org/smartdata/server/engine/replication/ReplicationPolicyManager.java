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
package org.smartdata.server.engine.replication;

import lombok.extern.slf4j.Slf4j;
import org.smartdata.exception.NotFoundException;
import org.smartdata.exception.StateTransitionException;
import org.smartdata.metastore.MetaStore;
import org.smartdata.metastore.dao.ReplicationPolicyDao;
import org.smartdata.metastore.dao.ReplicationPolicyRuleDao;
import org.smartdata.metastore.dao.Searchable;
import org.smartdata.metastore.dao.SearchableService;
import org.smartdata.metastore.model.SearchResult;
import org.smartdata.metastore.queries.PageRequest;
import org.smartdata.metastore.queries.sort.ReplicationPolicySortField;
import org.smartdata.model.ClusterInfo;
import org.smartdata.model.replication.ReplicationPoliciesInfo;
import org.smartdata.model.replication.ReplicationPolicyInfo;
import org.smartdata.model.replication.ReplicationPolicyStatus;
import org.smartdata.model.replication.ReplicationSchedule;
import org.smartdata.model.request.ReplicationPolicySearchRequest;
import org.smartdata.security.SmartPrincipalManager;
import org.smartdata.server.engine.ClusterListener;
import org.smartdata.server.engine.ClusterManager;
import org.smartdata.server.engine.HiveCatalogManager;
import org.smartdata.server.engine.RuleManager;
import org.smartdata.server.engine.ServerContext;
import org.smartdata.server.engine.audit.AuditService;
import org.smartdata.server.engine.audit.Auditable;
import org.smartdata.server.engine.audit.aspect.Audit;
import org.smartdata.server.engine.audit.aspect.AuditId;
import org.smartdata.server.engine.audit.aspect.ReturnsAuditId;
import org.smartdata.server.engine.replication.rule.MetastoreReplicationSourceCatalog;
import org.smartdata.server.engine.replication.rule.ReplicationRootsResolver;
import org.smartdata.server.engine.replication.rule.ReplicationRuleGenerator;
import org.smartdata.server.engine.replication.rule.SourceNameserviceResolver;
import org.springframework.dao.DuplicateKeyException;

import java.io.IOException;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.stream.Collectors;

import static org.smartdata.metastore.utils.MetaStoreUtils.logAndBuildMetastoreException;
import static org.smartdata.model.audit.UserActivityObject.REPLICATION_POLICY;
import static org.smartdata.model.audit.UserActivityOperation.CREATE;
import static org.smartdata.model.audit.UserActivityOperation.DELETE;
import static org.smartdata.model.audit.UserActivityOperation.START;
import static org.smartdata.model.audit.UserActivityOperation.STOP;
import static org.smartdata.model.audit.UserActivityOperation.UPDATE;
import static org.smartdata.model.replication.ReplicationPolicyStatus.ACTIVE;
import static org.smartdata.model.replication.ReplicationPolicyStatus.COMPLETED;
import static org.smartdata.model.replication.ReplicationPolicyStatus.CREATED;
import static org.smartdata.model.replication.ReplicationPolicyStatus.PAUSED;

/**
 * Manages the replication policies. Listens to the changes of the target clusters
 * to prevent breaking the policies.
 */
@Slf4j
public class ReplicationPolicyManager implements ClusterListener, Auditable {
  private static final Set<ReplicationPolicyStatus> NOT_COMPLETED_STATUSES =
      EnumSet.of(CREATED, ACTIVE, PAUSED);

  private static final Set<ReplicationPolicyStatus> EDITABLE_STATUSES = EnumSet.of(CREATED, PAUSED);
  // statuses of the policies whose rules may already be launched
  private static final Set<ReplicationPolicyStatus> LAUNCHED_STATUSES = EnumSet.of(ACTIVE, PAUSED);

  private final MetaStore metaStore;
  private final ReplicationPolicyDao policyDao;
  private final ReplicationPolicyRuleDao policyRuleDao;
  private final ClusterManager clusterManager;
  private final HiveCatalogManager hiveCatalogManager;
  private final ReplicationPolicyValidator validator;
  private final ReplicationPolicyRuleUpdater ruleUpdater;
  private final ReplicationPolicyOverlapValidator overlapValidator;
  private final ReplicationPolicyRuleSynchronizer ruleSynchronizer;
  private final AuditService auditService;
  private final SmartPrincipalManager principalManager;
  private final Searchable<ReplicationPolicySearchRequest, ReplicationPolicyInfo,
      ReplicationPolicySortField> searchService;
  private final Clock clock;
  // launched one by one, so that overlapping policies can't be launched together
  private final Object launchLock = new Object();

  public ReplicationPolicyManager(
      ServerContext context,
      ClusterManager clusterManager,
      HiveCatalogManager hiveCatalogManager,
      RuleManager ruleManager,
      ReplicationPolicyRuleSynchronizer ruleSynchronizer,
      AuditService auditService,
      SmartPrincipalManager principalManager) {
    this(context, clusterManager, hiveCatalogManager, ruleManager, ruleSynchronizer,
        auditService, principalManager, Clock.systemUTC());
  }

  public ReplicationPolicyManager(
      ServerContext context,
      ClusterManager clusterManager,
      HiveCatalogManager hiveCatalogManager,
      RuleManager ruleManager,
      ReplicationPolicyRuleSynchronizer ruleSynchronizer,
      AuditService auditService,
      SmartPrincipalManager principalManager,
      Clock clock) {
    this.metaStore = context.getMetaStore();
    this.policyDao = metaStore.replicationPolicyDao();
    this.policyRuleDao = metaStore.replicationPolicyRuleDao();
    this.clusterManager = clusterManager;
    this.hiveCatalogManager = hiveCatalogManager;
    this.ruleSynchronizer = ruleSynchronizer;
    this.validator = new ReplicationPolicyValidator(clusterManager, hiveCatalogManager);
    this.overlapValidator = new ReplicationPolicyOverlapValidator(policyRuleDao, ruleManager);
    this.ruleUpdater = new ReplicationPolicyRuleUpdater(
        policyRuleDao,
        new ReplicationPolicyRuleReader(policyRuleDao, metaStore.ruleDao()),
        metaStore.hmsSyncProgressDao(),
        ruleManager,
        new ReplicationRootsResolver(new MetastoreReplicationSourceCatalog(
            metaStore.hiveDatabaseDao(), metaStore.hiveTableDao(), metaStore.hivePartitionDao())),
        new SourceNameserviceResolver(context.getConf()),
        new ReplicationRuleGenerator(),
        clock);
    this.auditService = auditService;
    this.principalManager = principalManager;
    this.searchService = new SearchableService<>(policyDao, "replication policies");
    this.clock = clock;
  }

  public SearchResult<ReplicationPolicyInfo> search(
      ReplicationPolicySearchRequest searchRequest,
      PageRequest<ReplicationPolicySortField> pageRequest) throws IOException {
    return searchService.search(searchRequest, pageRequest);
  }

  public ReplicationPolicyInfo getPolicy(long id) throws IOException {
    return executeDbOperation(() -> policyDao.getById(id), "Error fetching policy " + id)
        .orElseThrow(() -> NotFoundException.forIdentifiableEntity("Replication policy", id));
  }

  public ReplicationPoliciesInfo getPoliciesInfo() throws IOException {
    return executeDbOperation(policyDao::getPoliciesInfo, "Error fetching policies info");
  }

  public List<String> getTags() throws IOException {
    return executeDbOperation(policyDao::getTags, "Error fetching policy tags");
  }

  /**
   * Creates the policy in the {@link ReplicationPolicyStatus#CREATED} status along with its rules,
   * which aren't launched until the policy is started.
   *
   * @param policy policy settings. Id, owner, status and timestamps are ignored.
   */
  public ReplicationPolicyInfo createPolicy(ReplicationPolicyInfo policy) throws IOException {
    long id = insertPolicy(policy);
    ruleSynchronizer.synchronize(id);
    return getPolicy(id);
  }

  /**
   * The validator locks the target cluster until the policy creation is committed.
   */
  @ReturnsAuditId
  @Audit(objectType = REPLICATION_POLICY, operation = CREATE, transactional = true)
  private long insertPolicy(ReplicationPolicyInfo policy) throws IOException {
    if (!hiveCatalogManager.isInitialized()) {
      throw new StateTransitionException("Replication policies can't be created, "
          + "until the databases and tables of the source Hive are fetched");
    }

    Instant now = clock.instant();
    ReplicationPolicyInfo newPolicy = validator.validate(ReplicationPolicyInfo.builder()
            .owner(currentUser())
            .status(CREATED)
            .createTime(now)
            .updateTime(now)
            .build(), policy);

    long id = executeDbOperation(
        () -> policyDao.insert(newPolicy), "Error creating policy " + newPolicy.getName());
    updateRules(newPolicy.toBuilder().id(id).build());
    return id;
  }

  /**
   * Updates settings of the policy, which is neither {@link ReplicationPolicyStatus#ACTIVE running}
   * nor {@link ReplicationPolicyStatus#COMPLETED completed}.
   *
   * @param policy new policy settings. Id, owner, status and timestamps are ignored.
   */
  public ReplicationPolicyInfo updatePolicy(long id, ReplicationPolicyInfo policy)
      throws IOException {
    updatePolicySettings(id, policy);
    ruleSynchronizer.synchronize(id);
    return getPolicy(id);
  }

  /**
   * The validator locks the target cluster until the policy update is committed.
   */
  @Audit(objectType = REPLICATION_POLICY, operation = UPDATE, transactional = true)
  private void updatePolicySettings(@AuditId long id, ReplicationPolicyInfo policy)
      throws IOException {
    ReplicationPolicyInfo oldPolicy = getPolicyForUpdate(id);
    if (!EDITABLE_STATUSES.contains(oldPolicy.getStatus())) {
      throw policyUpdateException(oldPolicy);
    }

    ReplicationPolicyInfo updatedPolicy = validator.validate(oldPolicy, policy)
        .toBuilder()
        .updateTime(clock.instant())
        .build();

    executeDbOperation(() -> policyDao.updateSettings(updatedPolicy, EDITABLE_STATUSES),
        "Error updating policy " + id);
    if (isReplicationChanged(oldPolicy, updatedPolicy)) {
      updateRules(oldPolicy, updatedPolicy);
    }
  }

  /**
   * Launches the created or resumes the paused policy. The single run is executed immediately if
   * its time has already passed.
   */
  public void startPolicy(long id) throws IOException {
    synchronized (launchLock) {
      launchPolicy(id);
    }
    ruleSynchronizer.synchronize(id);
  }

  @Audit(objectType = REPLICATION_POLICY, operation = START, transactional = true)
  private void launchPolicy(@AuditId long id) throws IOException {
    ReplicationPolicyInfo policy = changeStatus(id, EnumSet.of(CREATED, PAUSED), ACTIVE);
    checkScheduleNotEnded(policy.getSchedule());
    // source locations or the target cluster may have changed since the rules were generated
    updateRules(policy);
    overlapValidator.validateLaunch(id, searchPolicies(
        ReplicationPolicySearchRequest.builder().statuses(Collections.singletonList(ACTIVE))));
  }

  /**
   * Stops the policy, dropping unfinished operations of its running rules, which are resubmitted
   * once the policy is started again. Operations of the finished rules aren't dropped, since these
   * rules can't resubmit them.
   */
  public void pausePolicy(long id) throws IOException {
    stopPolicy(id);
    ruleSynchronizer.synchronize(id);
  }

  @Audit(objectType = REPLICATION_POLICY, operation = STOP, transactional = true)
  private void stopPolicy(@AuditId long id) throws IOException {
    changeStatus(id, EnumSet.of(ACTIVE), PAUSED);
  }

  /**
   * Finishes the policy, after which it can't be launched or modified anymore.
   * Rules of the policy are deleted.
   */
  public void completePolicy(long id) throws IOException {
    finishPolicy(id);
    ruleSynchronizer.synchronize(id);
  }

  @Audit(objectType = REPLICATION_POLICY, operation = DELETE, transactional = true)
  private void finishPolicy(@AuditId long id) throws IOException {
    changeStatus(id, NOT_COMPLETED_STATUSES, COMPLETED);
    ruleUpdater.markRulesObsolete(id);
  }

  /**
   * Prevents changing the target of the launched policies and removing the Hive Thrift URI used by
   * metadata replication. Rules of the policies not launched yet are updated on launch.
   */
  @Override
  public void beforeClusterUpdate(ClusterInfo oldCluster, ClusterInfo newCluster)
      throws IOException {
    if (newCluster.getHiveThriftUri() == null) {
      List<ReplicationPolicyInfo> metadataReplicationPolicies =
          getNotCompletedPolicies(newCluster.getId()).stream()
              .filter(policy -> policy.getMetadataReplication().isEnabled())
              .collect(Collectors.toList());
      if (!metadataReplicationPolicies.isEmpty()) {
        throw new IllegalArgumentException(
            "Hive Thrift URI can't be removed, because it's used for the metadata replication "
                + "by the policies: " + policyNames(metadataReplicationPolicies));
      }
    }

    if (isReplicationTargetChanged(oldCluster, newCluster)) {
      List<ReplicationPolicyInfo> launchedPolicies =
          getNotCompletedPolicies(newCluster.getId()).stream()
              .filter(policy -> LAUNCHED_STATUSES.contains(policy.getStatus()))
              .collect(Collectors.toList());
      if (!launchedPolicies.isEmpty()) {
        throw new IllegalArgumentException("URIs and nameservice of the cluster can't be changed, "
            + "because it's used by the launched policies: " + policyNames(launchedPolicies));
      }
    }
  }

  /**
   * Prevents completing the cluster, which is used by the not completed policies.
   */
  @Override
  public void beforeClusterComplete(ClusterInfo cluster) throws IOException {
    List<ReplicationPolicyInfo> policies = getNotCompletedPolicies(cluster.getId());
    if (!policies.isEmpty()) {
      throw new StateTransitionException(
          "Cluster can't be completed until its replication policies are completed: "
              + policyNames(policies));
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

  private List<ReplicationPolicyInfo> getNotCompletedPolicies(long clusterId) throws IOException {
    return searchPolicies(ReplicationPolicySearchRequest.builder()
        .targetClusterIds(Collections.singletonList(clusterId))
        .statuses(new ArrayList<>(NOT_COMPLETED_STATUSES)));
  }

  private List<ReplicationPolicyInfo> searchPolicies(
      ReplicationPolicySearchRequest.Builder searchRequest) throws IOException {
    return searchService.search(searchRequest.build());
  }

  private void updateRules(ReplicationPolicyInfo policy) throws IOException {
    updateRules(policy, policy);
  }

  private void updateRules(ReplicationPolicyInfo previousPolicy, ReplicationPolicyInfo policy)
      throws IOException {
    // the owner is unknown for the policies created before it was stored
    String ruleOwner = Optional.ofNullable(policy.getOwner()).orElseGet(this::currentUser);
    // the lock prevents concurrent changes of the cluster URIs
    ClusterInfo targetCluster = clusterManager.getClusterForUpdate(policy.getTargetClusterId());
    ruleUpdater.updateRules(previousPolicy, policy, targetCluster, ruleOwner);
  }

  private String currentUser() {
    return principalManager.getCurrentPrincipal().getName();
  }

  private static boolean isReplicationChanged(
      ReplicationPolicyInfo oldPolicy, ReplicationPolicyInfo newPolicy) {
    return !(Objects.equals(oldPolicy.getSource(), newPolicy.getSource())
        && Objects.equals(oldPolicy.getTargetClusterId(), newPolicy.getTargetClusterId())
        && Objects.equals(oldPolicy.getDataReplication(), newPolicy.getDataReplication())
        && Objects.equals(oldPolicy.getMetadataReplication(), newPolicy.getMetadataReplication())
        && Objects.equals(oldPolicy.getSchedule(), newPolicy.getSchedule()));
  }

  private static boolean isReplicationTargetChanged(
      ClusterInfo oldCluster, ClusterInfo newCluster) {
    return !(Objects.equals(oldCluster.getHdfsUri(), newCluster.getHdfsUri())
        && Objects.equals(oldCluster.getHiveThriftUri(), newCluster.getHiveThriftUri())
        && Objects.equals(oldCluster.getHdfsNameservice(), newCluster.getHdfsNameservice()));
  }

  private static List<String> policyNames(List<ReplicationPolicyInfo> policies) {
    return policies.stream()
        .map(ReplicationPolicyInfo::getName)
        .collect(Collectors.toList());
  }

  /**
   * Fetches the policy, locking it against concurrent changes until the end of the transaction.
   */
  private ReplicationPolicyInfo getPolicyForUpdate(long id) throws IOException {
    return executeDbOperation(
        () -> policyDao.getByIdForUpdate(id), "Error fetching policy " + id)
        .orElseThrow(() -> NotFoundException.forIdentifiableEntity("Replication policy", id));
  }

  private ReplicationPolicyInfo changeStatus(
      long id,
      Set<ReplicationPolicyStatus> allowedStatuses,
      ReplicationPolicyStatus newStatus) throws IOException {
    ReplicationPolicyInfo policy = getPolicyForUpdate(id);
    if (!allowedStatuses.contains(policy.getStatus())) {
      throw StateTransitionException.forReplicationPolicy(policy.getStatus(), newStatus);
    }

    executeDbOperation(
        () -> policyDao.updateStatus(id, allowedStatuses, newStatus, clock.instant()),
        "Error updating policy " + id);
    return policy;
  }

  private void checkScheduleNotEnded(ReplicationSchedule schedule)
      throws StateTransitionException {
    Instant endTime = schedule.getEndTime();
    if (endTime != null && !clock.instant().isBefore(endTime)) {
      throw new StateTransitionException("Replication policy can't be launched, because its "
          + "schedule ended at " + endTime + ", change the schedule first");
    }
  }

  private static StateTransitionException policyUpdateException(ReplicationPolicyInfo policy) {
    return new StateTransitionException(policy.getStatus() == ACTIVE
        ? "Active replication policy can't be updated, pause it first: " + policy.getId()
        : "Completed replication policy can't be updated: " + policy.getId());
  }

  private <T> T executeDbOperation(Callable<T> operation, String errorMessage)
      throws IOException {
    try {
      return operation.call();
    } catch (DuplicateKeyException exception) {
      throw new IllegalArgumentException(
          "Replication policy with the same name already exists", exception);
    } catch (Exception exception) {
      throw logAndBuildMetastoreException(log, errorMessage, exception);
    }
  }
}
