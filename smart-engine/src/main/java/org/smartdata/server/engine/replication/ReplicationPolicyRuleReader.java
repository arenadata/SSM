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
import org.smartdata.metastore.dao.ReplicationPolicyRuleDao;
import org.smartdata.metastore.dao.RuleDao;
import org.smartdata.model.RuleInfo;
import org.smartdata.model.replication.ReplicationPolicyRule;
import org.smartdata.model.request.RuleSearchRequest;

import java.io.IOException;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * Reads the rules generated from the replication policies.
 */
@RequiredArgsConstructor
class ReplicationPolicyRuleReader {
  private final ReplicationPolicyRuleDao policyRuleDao;
  private final RuleDao ruleDao;

  /**
   * @return links of the policy to its rules, except the obsolete ones
   */
  List<ReplicationPolicyRule> getActualRules(long policyId) {
    return policyRuleDao.getByPolicyId(policyId).stream()
        .filter(policyRule -> !policyRule.isObsolete())
        .collect(Collectors.toList());
  }

  /**
   * @return linked rules by their ids, without the rules missing in the metastore
   */
  Map<Long, RuleInfo> getRuleInfos(List<ReplicationPolicyRule> policyRules) throws IOException {
    // the empty list of ids isn't a filter
    if (policyRules.isEmpty()) {
      return Collections.emptyMap();
    }
    RuleSearchRequest searchRequest = RuleSearchRequest.builder()
        .ids(policyRules.stream()
            .map(ReplicationPolicyRule::getRuleId)
            .collect(Collectors.toList()))
        .includeDeletedRules(true)
        .build();
    return ruleDao.search(searchRequest)
        .stream()
        .collect(Collectors.toMap(RuleInfo::getId, Function.identity()));
  }
}
