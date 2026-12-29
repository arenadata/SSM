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
package org.smartdata.server.engine.audit;

import org.junit.Before;
import org.junit.Test;
import org.smartdata.model.replication.ReplicationPolicyInfo;
import org.smartdata.server.engine.replication.ReplicationPolicyTestBase;

import static org.junit.Assert.assertThrows;
import static org.smartdata.metastore.dao.ReplicationTestData.policy;
import static org.smartdata.model.audit.UserActivityObject.REPLICATION_POLICY;

public class TestReplicationPolicyLifecycleLogger extends ReplicationPolicyTestBase {
  private AuditEventsTestSupport auditSupport;

  @Before
  public void init() {
    auditSupport = new AuditEventsTestSupport(auditService);
  }

  @Test
  public void testCreatePolicy() throws Exception {
    long id = policyManager.createPolicy(policy("sales", clusterId, "db1").build()).getId();

    auditSupport.assertEvents(REPLICATION_POLICY, id + " CREATE SUCCESS");
  }

  @Test
  public void testCreateInvalidPolicy() throws Exception {
    assertThrows(IllegalArgumentException.class,
        () -> policyManager.createPolicy(policy("sales", clusterId, "unknown").build()));

    // id of the failed creation is unknown
    auditSupport.assertEvents(REPLICATION_POLICY, "null CREATE FAILURE");
  }

  @Test
  public void testStatusTransitions() throws Exception {
    long id = policyManager.createPolicy(policy("sales", clusterId, "db1").build()).getId();

    policyManager.startPolicy(id);
    policyManager.pausePolicy(id);
    policyManager.completePolicy(id);
    assertThrows(Exception.class, () -> policyManager.startPolicy(id));

    auditSupport.assertEvents(REPLICATION_POLICY,
        id + " CREATE SUCCESS",
        id + " START SUCCESS",
        id + " STOP SUCCESS",
        id + " DELETE SUCCESS",
        id + " START FAILURE");
  }

  @Test
  public void testUpdatePolicy() throws Exception {
    ReplicationPolicyInfo policy = policyManager.createPolicy(
        policy("sales", clusterId, "db1").build());
    long id = policy.getId();

    policyManager.updatePolicy(id, policy.toBuilder().name("sales_v2").build());
    assertThrows(IllegalArgumentException.class,
        () -> policyManager.updatePolicy(id, policy.toBuilder().name(" ").build()));

    auditSupport.assertEvents(REPLICATION_POLICY,
        id + " CREATE SUCCESS",
        id + " UPDATE SUCCESS",
        id + " UPDATE FAILURE");
  }
}
