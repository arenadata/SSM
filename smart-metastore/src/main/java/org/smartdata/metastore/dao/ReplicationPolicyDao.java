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

import org.smartdata.metastore.queries.sort.ReplicationPolicySortField;
import org.smartdata.model.replication.ReplicationPoliciesInfo;
import org.smartdata.model.replication.ReplicationPolicyInfo;
import org.smartdata.model.replication.ReplicationPolicyStatus;
import org.smartdata.model.request.ReplicationPolicySearchRequest;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;

public interface ReplicationPolicyDao extends Searchable<
    ReplicationPolicySearchRequest, ReplicationPolicyInfo, ReplicationPolicySortField> {

  Optional<ReplicationPolicyInfo> getById(long id);

  /**
   * Fetches the policy and locks it until the end of the current transaction.
   */
  Optional<ReplicationPolicyInfo> getByIdForUpdate(long id);

  /**
   * Inserts the policy ignoring its id.
   *
   * @return generated id of the policy
   */
  long insert(ReplicationPolicyInfo policy);

  /**
   * Updates all the fields of the policy with the same id and one of the expected statuses,
   * except the status, last rule error and creation time.
   *
   * @return true if the policy with one of the expected statuses was found and updated
   */
  boolean updateSettings(
      ReplicationPolicyInfo policy, Set<ReplicationPolicyStatus> expectedStatuses);

  /**
   * Changes the status of the policy, if it has one of the expected statuses.
   *
   * @return true if the policy with one of the expected statuses was found and updated
   */
  boolean updateStatus(long id, Set<ReplicationPolicyStatus> expectedStatuses,
      ReplicationPolicyStatus newStatus, Instant updateTime);

  /**
   * @param error error of the last update of the policy rules or null to clear it
   */
  void updateLastRuleError(long id, String error);

  /**
   * Returns distinct tags of all the policies in the alphabetical order.
   */
  List<String> getTags();

  ReplicationPoliciesInfo getPoliciesInfo();
}
