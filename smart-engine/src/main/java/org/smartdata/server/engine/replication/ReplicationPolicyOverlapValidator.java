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

import lombok.RequiredArgsConstructor;
import org.smartdata.action.SyncAction;
import org.smartdata.exception.StateTransitionException;
import org.smartdata.metastore.dao.ReplicationPolicyRuleDao;
import org.smartdata.model.RuleInfo;
import org.smartdata.model.RuleState;
import org.smartdata.model.replication.ReplicationPolicyInfo;
import org.smartdata.model.replication.ReplicationPolicyRule;
import org.smartdata.model.replication.ReplicationRuleType;
import org.smartdata.model.rule.RuleTranslationResult;
import org.smartdata.server.engine.RuleManager;

import java.io.IOException;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import static org.smartdata.utils.PathUtil.addPathSeparator;

/**
 * Rejects launching the policy, if its source directories are already replicated by another running
 * policy or sync rule: a file change is applied by only one of the rules covering the file, so
 * overlapping rules would lose changes.
 */
@RequiredArgsConstructor
class ReplicationPolicyOverlapValidator {
  private static final String ALL_FILES_PATTERN = "/*";

  private final ReplicationPolicyRuleDao policyRuleDao;
  private final RuleManager ruleManager;

  /**
   * @param activePolicies running policies, may include the launched policy itself
   */
  void validateLaunch(long policyId, List<ReplicationPolicyInfo> activePolicies)
      throws IOException {
    List<ReplicationPolicyRule> policyRules = policyRuleDao.getAll();
    List<String> roots = getDataRoots(policyId, policyRules);
    Map<Long, String> otherPolicyNames = getOtherPolicyNames(policyId, activePolicies);
    validateNoOverlapWithPolicies(roots, policyRules, otherPolicyNames);
    validateNoOverlapWithUserRules(roots, policyRules);
  }

  private static List<String> getDataRoots(
      long policyId, List<ReplicationPolicyRule> policyRules) {
    return policyRules.stream()
        .filter(rule -> rule.getPolicyId() == policyId && isActualDataRule(rule))
        .map(rule -> addPathSeparator(rule.getSource()))
        .distinct()
        .collect(Collectors.toList());
  }

  private static Map<Long, String> getOtherPolicyNames(
      long policyId, List<ReplicationPolicyInfo> activePolicies) {
    return activePolicies.stream()
        .filter(policy -> policy.getId() != policyId)
        .collect(Collectors.toMap(
            ReplicationPolicyInfo::getId, ReplicationPolicyInfo::getName));
  }

  private static void validateNoOverlapWithPolicies(List<String> roots,
      List<ReplicationPolicyRule> policyRules, Map<Long, String> otherPolicyNames)
      throws StateTransitionException {
    for (ReplicationPolicyRule rule : policyRules) {
      String policyName = otherPolicyNames.get(rule.getPolicyId());
      if (policyName != null && isActualDataRule(rule)) {
        validateNoOverlap(roots, addPathSeparator(rule.getSource()),
            "replication policy " + policyName);
      }
    }
  }

  /**
   * Checks the active sync rules created by users, i.e. not linked to any policy.
   */
  private void validateNoOverlapWithUserRules(
      List<String> roots, List<ReplicationPolicyRule> policyRules) throws IOException {
    Set<Long> policyRuleIds = policyRules.stream()
        .map(ReplicationPolicyRule::getRuleId)
        .collect(Collectors.toSet());
    for (RuleInfo rule : ruleManager.listRulesInfo()) {
      if (rule.getState() == RuleState.ACTIVE && !policyRuleIds.contains(rule.getId())) {
        for (String pathPattern : getSyncedPathPatterns(rule)) {
          validateNoOverlap(roots, literalPrefix(pathPattern), "rule " + rule.getId());
        }
      }
    }
  }

  private static boolean isActualDataRule(ReplicationPolicyRule rule) {
    return !rule.isObsolete() && rule.getType() == ReplicationRuleType.DATA;
  }

  private List<String> getSyncedPathPatterns(RuleInfo rule) throws IOException {
    RuleTranslationResult translationResult = ruleManager.translateRule(rule.getRuleText());
    if (!translationResult.getCmdDescriptor().getActionNames().contains(SyncAction.NAME)) {
      return Collections.emptyList();
    }
    List<String> pathPatterns = translationResult.getPathPatterns();
    return pathPatterns.isEmpty()
        ? Collections.singletonList(ALL_FILES_PATTERN)
        : pathPatterns;
  }

  /**
   * Returns the part before the first wildcard, which prefixes any path matched by the pattern, or
   * the whole path without wildcards.
   */
  private static String literalPrefix(String pathPattern) {
    for (int i = 0; i < pathPattern.length(); i++) {
      char patternChar = pathPattern.charAt(i);
      if (patternChar == '*' || patternChar == '?') {
        return pathPattern.substring(0, i);
      }
    }
    return addPathSeparator(pathPattern);
  }

  private static void validateNoOverlap(
      List<String> roots, String anotherSource, String anotherSourceOwner)
      throws StateTransitionException {
    for (String root : roots) {
      if (root.startsWith(anotherSource) || anotherSource.startsWith(root)) {
        throw new StateTransitionException("Replication policy can't be launched, because its "
            + "source directory " + root + " overlaps with " + anotherSource
            + ", which is already replicated by the " + anotherSourceOwner);
      }
    }
  }
}
