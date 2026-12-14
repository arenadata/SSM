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
package org.smartdata.metastore.dao;

import org.smartdata.model.replication.ReplicationPolicyRule;

import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * Stores links between the replication policies and their rules.
 */
public interface ReplicationPolicyRuleDao {

  void insert(ReplicationPolicyRule rule);

  Optional<ReplicationPolicyRule> getByRuleId(long ruleId);

  /**
   * Returns both actual and obsolete rules of the policy.
   */
  List<ReplicationPolicyRule> getByPolicyId(long policyId);

  List<ReplicationPolicyRule> getAll();

  /**
   * Returns IDs of the policies having any rules, actual or obsolete.
   */
  Set<Long> getPolicyIds();

  /**
   * Marks the actual rules as obsolete, leaving the already obsolete ones unchanged.
   */
  void markObsolete(Collection<Long> ruleIds, Instant obsoleteSince);

  void delete(long ruleId);
}
