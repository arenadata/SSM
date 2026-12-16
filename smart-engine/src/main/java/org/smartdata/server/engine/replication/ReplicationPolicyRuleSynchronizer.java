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

import com.google.common.util.concurrent.Striped;
import lombok.extern.slf4j.Slf4j;
import org.smartdata.AbstractService;
import org.smartdata.conf.SmartConfKeys;
import org.smartdata.exception.NotFoundException;
import org.smartdata.metastore.dao.ReplicationPolicyDao;
import org.smartdata.metastore.dao.ReplicationPolicyRuleDao;
import org.smartdata.model.RuleState;
import org.smartdata.model.replication.ReplicationPolicyInfo;
import org.smartdata.model.replication.ReplicationPolicyRule;
import org.smartdata.model.replication.ReplicationPolicyStatus;
import org.smartdata.security.SmartPrincipal;
import org.smartdata.security.SmartPrincipalManager;
import org.smartdata.server.engine.RuleManager;
import org.smartdata.server.engine.ServerContext;

import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.Lock;
import java.util.stream.Collectors;

/**
 * Brings the running rules of the policies in line with the stored ones: deletes the obsolete
 * rules, registers the new ones and launches or stops them by the policy status.
 *
 * <p>The synchronization is idempotent. It runs after each policy change and periodically, to
 * finish the changes interrupted by an error or a restart.
 */
@Slf4j
public class ReplicationPolicyRuleSynchronizer extends AbstractService {
  private static final int POLICY_LOCK_STRIPES = 16;

  private final ReplicationPolicyDao policyDao;
  private final ReplicationPolicyRuleDao policyRuleDao;
  private final RuleManager ruleManager;
  private final SmartPrincipalManager principalManager;
  private final long syncIntervalMs;
  // rules of the same policy shouldn't be synchronized concurrently
  private final Striped<Lock> policyLocks;
  private final ScheduledExecutorService executorService;

  public ReplicationPolicyRuleSynchronizer(
      ServerContext context, RuleManager ruleManager, SmartPrincipalManager principalManager) {
    super(context);
    this.policyDao = context.getMetaStore().replicationPolicyDao();
    this.policyRuleDao = context.getMetaStore().replicationPolicyRuleDao();
    this.ruleManager = ruleManager;
    this.principalManager = principalManager;
    this.syncIntervalMs = context.getConf().getLong(
        SmartConfKeys.SMART_REPLICATION_POLICY_RULES_SYNC_INTERVAL_MS_KEY,
        SmartConfKeys.SMART_REPLICATION_POLICY_RULES_SYNC_INTERVAL_MS_DEFAULT);
    this.policyLocks = Striped.lock(POLICY_LOCK_STRIPES);
    this.executorService = Executors.newSingleThreadScheduledExecutor();
  }

  @Override
  public void init() throws IOException {
  }

  @Override
  public void start() throws IOException {
    executorService.scheduleWithFixedDelay(
        this::synchronizeAll, 0, syncIntervalMs, TimeUnit.MILLISECONDS);
  }

  @Override
  public void stop() throws IOException {
    executorService.shutdownNow();
  }

  /**
   * Synchronizes the rules of the policy. Errors aren't thrown, since the policy is already
   * changed: the error is stored as the policy's last rule error, and the synchronization is
   * retried later. Shouldn't be called in a transaction.
   */
  public void synchronize(long policyId) {
    synchronize(policyId, false);
  }

  void synchronizeAll() {
    try {
      // the policy has the rules to synchronize, until it's completed and its rules are deleted
      for (long policyId : policyRuleDao.getPolicyIds()) {
        synchronize(policyId, true);
      }
    } catch (Exception exception) {
      log.error("Error synchronizing rules of replication policies", exception);
    }
  }

  /**
   * @param onBehalfOfOwner whether the rules are changed on behalf of the policy owner
   *     instead of the current user, e.g. by the background synchronization
   */
  private void synchronize(long policyId, boolean onBehalfOfOwner) {
    Lock policyLock = policyLocks.get(policyId);
    policyLock.lock();
    try {
      // the status is fetched under the lock, since it can be changed concurrently
      Optional<ReplicationPolicyInfo> policy = policyDao.getById(policyId);
      if (!policy.isPresent()) {
        return;
      }
      if (onBehalfOfOwner) {
        principalManager.setCurrentPrincipal(new SmartPrincipal(policy.get().getOwner()));
      }
      try {
        String error = synchronizeRules(policy.get());
        updateLastRuleError(policy.get(), error);
      } finally {
        if (onBehalfOfOwner) {
          principalManager.unsetCurrentPrincipal();
        }
      }
    } catch (Exception exception) {
      log.error("Error synchronizing rules of replication policy {}", policyId, exception);
    } finally {
      policyLock.unlock();
    }
  }

  /**
   * @return message of the first error or null, if the synchronization is successful
   */
  private String synchronizeRules(ReplicationPolicyInfo policy) {
    Map<Boolean, List<ReplicationPolicyRule>> rulesByObsolescence =
        policyRuleDao.getByPolicyId(policy.getId()).stream()
            .collect(Collectors.partitioningBy(ReplicationPolicyRule::isObsolete));

    String error = null;
    for (ReplicationPolicyRule rule : rulesByObsolescence.get(true)) {
      error = firstError(error, rule, () -> deleteRule(rule));
    }
    // new rules can have the sources of the obsolete ones, so they're launched only after the
    // obsolete ones are deleted; stopping is always safe
    boolean canLaunchRules = error == null;
    for (ReplicationPolicyRule rule : rulesByObsolescence.get(false)) {
      error = firstError(error, rule,
          () -> updateRuleState(rule, policy.getStatus(), canLaunchRules));
    }
    return error;
  }

  private String firstError(
      String previousError, ReplicationPolicyRule rule, RuleOperation operation) {
    try {
      operation.execute();
      return previousError;
    } catch (Exception exception) {
      log.error("Error synchronizing rule {} of replication policy {}",
          rule.getRuleId(), rule.getPolicyId(), exception);
      return previousError != null
          ? previousError
          : "Error updating rule " + rule.getRuleId() + ": " + exception.getMessage();
    }
  }

  private void deleteRule(ReplicationPolicyRule rule) throws IOException {
    try {
      ruleManager.registerPolicyRule(rule.getRuleId());
      ruleManager.deletePolicyRule(rule.getRuleId());
    } catch (NotFoundException exception) {
      log.debug("Rule {} is already deleted", rule.getRuleId());
    }
    policyRuleDao.delete(rule.getRuleId());
  }

  private void updateRuleState(ReplicationPolicyRule rule,
      ReplicationPolicyStatus policyStatus, boolean canLaunchRule) throws IOException {
    long ruleId = rule.getRuleId();
    ruleManager.registerPolicyRule(ruleId);

    // the rule is finished after the end of the policy schedule and can't be launched again
    RuleState ruleState = ruleManager.getRuleInfo(ruleId).getState();
    boolean shouldRun = policyStatus == ReplicationPolicyStatus.ACTIVE;
    if (shouldRun && canLaunchRule
        && (ruleState == RuleState.NEW || ruleState == RuleState.DISABLED)) {
      ruleManager.activatePolicyRule(ruleId);
    } else if (!shouldRun && ruleState == RuleState.ACTIVE) {
      ruleManager.disablePolicyRule(ruleId);
    }
  }

  private void updateLastRuleError(ReplicationPolicyInfo policy, String error) {
    if (!Objects.equals(policy.getLastRuleError(), error)) {
      policyDao.updateLastRuleError(policy.getId(), error);
    }
  }

  private interface RuleOperation {
    void execute() throws IOException;
  }
}
