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

import lombok.Getter;
import lombok.RequiredArgsConstructor;
import lombok.Value;
import lombok.extern.slf4j.Slf4j;
import org.smartdata.exception.StateTransitionException;
import org.smartdata.hive.rule.HmsSyncProgressDao;
import org.smartdata.metastore.dao.ReplicationPolicyRuleDao;
import org.smartdata.model.ClusterInfo;
import org.smartdata.model.RuleInfo;
import org.smartdata.model.replication.ReplicationPolicyInfo;
import org.smartdata.model.replication.ReplicationPolicyRule;
import org.smartdata.model.replication.ReplicationRuleType;
import org.smartdata.server.engine.RuleManager;
import org.smartdata.server.engine.replication.rule.GeneratedRule;
import org.smartdata.server.engine.replication.rule.MetadataReplicationScope;
import org.smartdata.server.engine.replication.rule.ReplicationRootsResolver;
import org.smartdata.server.engine.replication.rule.ReplicationRuleGenerationRequest;
import org.smartdata.server.engine.replication.rule.ReplicationRuleGenerator;
import org.smartdata.server.engine.replication.rule.SourceNameserviceResolver;

import java.io.IOException;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;

/**
 * Brings the stored rules of the policy in line with its settings. Only the metastore is modified,
 * in the transaction changing the policy; the {@link ReplicationPolicyRuleSynchronizer} applies the
 * rules after the commit.
 */
@Slf4j
@RequiredArgsConstructor
class ReplicationPolicyRuleUpdater {
  private final ReplicationPolicyRuleDao policyRuleDao;
  private final ReplicationPolicyRuleReader ruleReader;
  private final HmsSyncProgressDao hmsSyncProgressDao;
  private final RuleManager ruleManager;
  private final ReplicationRootsResolver rootsResolver;
  private final SourceNameserviceResolver nameserviceResolver;
  private final ReplicationRuleGenerator ruleGenerator;
  private final Clock clock;

  /**
   * Generates the rules from the policy settings and the Hive catalog. Existing rules with the same
   * text are kept, the others are marked obsolete and replaced. New metadata rules continue
   * the replaced ones from their last handled events.
   *
   * @param previousPolicy policy, from which the current rules were generated
   * @param ruleOwner user, on whose behalf the new rules are executed
   */
  void updateRules(ReplicationPolicyInfo previousPolicy, ReplicationPolicyInfo policy,
      ClusterInfo targetCluster, String ruleOwner) throws IOException {
    Map<RuleKey, GeneratedRule> generatedRules = generateRules(policy, targetCluster);
    RuleChanges changes = compareWithActualRules(generatedRules, previousPolicy, policy);

    // before the insert, since a policy has only one actual rule per key
    policyRuleDao.markObsolete(changes.getObsoleteRuleIds(), clock.instant());
    for (Map.Entry<RuleKey, GeneratedRule> newRule : changes.getNewRules().entrySet()) {
      long ruleId = saveRule(policy.getId(), newRule.getKey(), newRule.getValue(), ruleOwner);
      Long lastEventId = changes.getContinuedProgress().get(newRule.getKey());
      if (lastEventId != null) {
        continueProgress(ruleId, lastEventId);
      }
    }
    log.info("Rules of replication policy {} are updated: {} new, {} obsolete", policy.getId(),
        changes.getNewRules().size(), changes.getObsoleteRuleIds().size());
  }

  /**
   * Marks all the rules of the policy as obsolete.
   */
  void markRulesObsolete(long policyId) {
    List<Long> ruleIds = ruleReader.getActualRules(policyId).stream()
        .map(ReplicationPolicyRule::getRuleId)
        .collect(Collectors.toList());
    policyRuleDao.markObsolete(ruleIds, clock.instant());
  }

  private long saveRule(long policyId, RuleKey ruleKey, GeneratedRule rule, String ruleOwner)
      throws IOException {
    long ruleId = ruleManager.savePolicyRule(rule.getRule().render(), ruleOwner);
    policyRuleDao.insert(ReplicationPolicyRule.builder()
        .ruleId(ruleId)
        .policyId(policyId)
        .type(ruleKey.getType())
        .source(ruleKey.getSource())
        .build());
    return ruleId;
  }

  private RuleChanges compareWithActualRules(Map<RuleKey, GeneratedRule> generatedRules,
      ReplicationPolicyInfo previousPolicy, ReplicationPolicyInfo policy) throws IOException {
    List<ReplicationPolicyRule> actualRules = ruleReader.getActualRules(policy.getId());
    Map<Long, RuleInfo> ruleInfos = ruleReader.getRuleInfos(actualRules);

    RuleChanges changes = new RuleChanges(generatedRules);
    for (ReplicationPolicyRule actualRule : actualRules) {
      RuleKey ruleKey = RuleKey.of(actualRule);
      GeneratedRule generatedRule = generatedRules.get(ruleKey);
      RuleInfo ruleInfo = ruleInfos.get(actualRule.getRuleId());
      if (generatedRule == null || ruleInfo == null) {
        changes.remove(actualRule);
      } else if (generatedRule.getRule().render().equals(ruleInfo.getRuleText())) {
        changes.keep(ruleKey);
      } else {
        changes.replace(actualRule, getProgressToContinue(actualRule, previousPolicy, policy));
      }
    }
    return changes;
  }

  private Map<RuleKey, GeneratedRule> generateRules(
      ReplicationPolicyInfo policy, ClusterInfo targetCluster) throws IOException {
    String sourceNameservice = nameserviceResolver.resolve();
    List<String> dataRoots = policy.getDataReplication().isEnabled()
        ? rootsResolver.resolveRoots(policy.getSource(), sourceNameservice)
        : Collections.emptyList();

    Map<RuleKey, GeneratedRule> rules = new LinkedHashMap<>();
    ReplicationRuleGenerationRequest request = ReplicationRuleGenerationRequest.of(
        policy, dataRoots, targetCluster, sourceNameservice);
    for (GeneratedRule rule : ruleGenerator.generate(request).getRules()) {
      rules.put(RuleKey.of(rule), rule);
    }

    if (rules.isEmpty()) {
      throw new IllegalArgumentException("There is nothing to replicate: none of the selected "
          + "databases and tables are located on the source HDFS " + sourceNameservice);
    }
    return rules;
  }

  /**
   * The progress is stored once the metadata rule is launched or continues another one.
   * The new rule starts from it, so it can't replicate the tables, events or target skipped
   * by the replaced rule: their past events would be lost.
   *
   * @return last event handled by the replaced rule, empty if it hasn't replicated anything
   */
  private Optional<Long> getProgressToContinue(ReplicationPolicyRule replacedRule,
      ReplicationPolicyInfo previousPolicy, ReplicationPolicyInfo policy)
      throws StateTransitionException {
    if (replacedRule.getType() != ReplicationRuleType.METADATA) {
      return Optional.empty();
    }
    String dbName = replacedRule.getSource();
    Optional<Long> lastEventId = hmsSyncProgressDao.getLastHandledEventId(replacedRule.getRuleId());
    if (lastEventId.isPresent() && !MetadataReplicationScope.of(policy, dbName)
        .isWithin(MetadataReplicationScope.of(previousPolicy, dbName))) {
      throw new StateTransitionException("Metadata replication of the database " + dbName
          + " can't be extended to other tables, events or target cluster, since the policy "
          + "has already been launched");
    }
    return lastEventId;
  }

  /**
   * Otherwise, the new rule would replay all the database events, including old DROPs.
   * The stored progress can lag behind, so the last events can be replayed, as after restart.
   */
  private void continueProgress(long ruleId, long lastEventId) {
    hmsSyncProgressDao.insertIfNotPresent(ruleId, lastEventId);
    log.info("Metadata rule {} continues from event {}", ruleId, lastEventId);
  }

  @Value
  private static class RuleKey {
    ReplicationRuleType type;
    String source;

    static RuleKey of(ReplicationPolicyRule rule) {
      return new RuleKey(rule.getType(), rule.getSource());
    }

    static RuleKey of(GeneratedRule rule) {
      return new RuleKey(rule.getType(), rule.getSource());
    }
  }

  /**
   * Difference between the generated and the actual rules of the policy.
   */
  @Getter
  private static class RuleChanges {
    /** Generated rules, except the kept ones. */
    private final Map<RuleKey, GeneratedRule> newRules;
    private final List<Long> obsoleteRuleIds = new ArrayList<>();
    /** Last events handled by the replaced metadata rules. */
    private final Map<RuleKey, Long> continuedProgress = new HashMap<>();

    RuleChanges(Map<RuleKey, GeneratedRule> generatedRules) {
      this.newRules = new LinkedHashMap<>(generatedRules);
    }

    void keep(RuleKey ruleKey) {
      newRules.remove(ruleKey);
    }

    void remove(ReplicationPolicyRule rule) {
      obsoleteRuleIds.add(rule.getRuleId());
    }

    void replace(ReplicationPolicyRule rule, Optional<Long> progressToContinue) {
      remove(rule);
      progressToContinue.ifPresent(lastEventId ->
          continuedProgress.put(RuleKey.of(rule), lastEventId));
    }
  }
}
