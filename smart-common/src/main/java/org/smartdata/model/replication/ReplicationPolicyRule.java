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
package org.smartdata.model.replication;

import lombok.Builder;
import lombok.Data;

import java.time.Instant;

/**
 * Link between the replication policy and the rule generated for it. The policy can have
 * only one actual rule with the same type and source.
 */
@Data
@Builder(toBuilder = true)
public class ReplicationPolicyRule {
  private final long ruleId;
  private final long policyId;
  private final ReplicationRuleType type;
  /** Database name for the metadata rules and root directory for the data rules. */
  private final String source;
  /** Time since which the rule isn't needed and should be deleted, null for the actual rules. */
  private final Instant obsoleteSince;

  public boolean isObsolete() {
    return obsoleteSince != null;
  }
}
