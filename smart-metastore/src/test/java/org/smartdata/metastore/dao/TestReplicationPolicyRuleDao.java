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

import org.junit.Before;
import org.junit.Test;
import org.smartdata.metastore.TestDaoBase;
import org.smartdata.model.replication.ReplicationPolicyRule;
import org.smartdata.model.replication.ReplicationRuleType;
import org.springframework.dao.DuplicateKeyException;

import java.time.Instant;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Optional;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;
import static org.smartdata.metastore.dao.ReplicationTestData.cluster;
import static org.smartdata.metastore.dao.ReplicationTestData.policy;
import static org.smartdata.model.replication.ReplicationRuleType.DATA;
import static org.smartdata.model.replication.ReplicationRuleType.METADATA;

public class TestReplicationPolicyRuleDao extends TestDaoBase {
  private static final Instant OBSOLETE_TIME = Instant.ofEpochMilli(1000L);

  private ReplicationPolicyRuleDao policyRuleDao;
  private long policyId;
  private long anotherPolicyId;

  @Before
  public void initDao() {
    policyRuleDao = daoProvider.replicationPolicyRuleDao();
    long clusterId = daoProvider.clusterDao().insert(cluster("backup").build());
    policyId = daoProvider.replicationPolicyDao()
        .insert(policy("sales", clusterId, "db1").build());
    anotherPolicyId = daoProvider.replicationPolicyDao()
        .insert(policy("clients", clusterId, "db2").build());
  }

  @Test
  public void testInsertAndGet() {
    ReplicationPolicyRule metadataRule = rule(1L, policyId, METADATA, "db1");
    ReplicationPolicyRule contentsRule = rule(2L, policyId, DATA, "/db1/");
    ReplicationPolicyRule rootRule = rule(3L, policyId, DATA, "/db1");
    ReplicationPolicyRule anotherPolicyRule = rule(4L, anotherPolicyId, METADATA, "db1");
    for (ReplicationPolicyRule rule
        : Arrays.asList(rootRule, metadataRule, contentsRule, anotherPolicyRule)) {
      policyRuleDao.insert(rule);
    }

    assertEquals(Optional.of(contentsRule), policyRuleDao.getByRuleId(2L));
    assertEquals(Optional.empty(), policyRuleDao.getByRuleId(5L));
    assertEquals(Arrays.asList(metadataRule, contentsRule, rootRule),
        policyRuleDao.getByPolicyId(policyId));
    assertEquals(Arrays.asList(metadataRule, contentsRule, rootRule, anotherPolicyRule),
        policyRuleDao.getAll());
    assertEquals(new HashSet<>(Arrays.asList(policyId, anotherPolicyId)),
        policyRuleDao.getPolicyIds());

    policyRuleDao.delete(2L);
    assertEquals(Arrays.asList(metadataRule, rootRule), policyRuleDao.getByPolicyId(policyId));
  }

  @Test
  public void testReplaceObsoleteRule() {
    policyRuleDao.insert(rule(1L, policyId, METADATA, "db1"));
    assertThrows(DuplicateKeyException.class,
        () -> policyRuleDao.insert(rule(2L, policyId, METADATA, "db1")));

    policyRuleDao.markObsolete(Collections.singletonList(1L), OBSOLETE_TIME);
    policyRuleDao.insert(rule(2L, policyId, METADATA, "db1"));
    // the time of the already obsolete rule is kept
    policyRuleDao.markObsolete(Collections.singletonList(1L), OBSOLETE_TIME.plusMillis(1L));
    policyRuleDao.markObsolete(Collections.emptyList(), OBSOLETE_TIME);

    assertEquals(
        Arrays.asList(
            rule(1L, policyId, METADATA, "db1").toBuilder().obsoleteSince(OBSOLETE_TIME).build(),
            rule(2L, policyId, METADATA, "db1")),
        policyRuleDao.getByPolicyId(policyId));
  }

  private static ReplicationPolicyRule rule(
      long ruleId, long policyId, ReplicationRuleType type, String source) {
    return ReplicationPolicyRule.builder()
        .ruleId(ruleId)
        .policyId(policyId)
        .type(type)
        .source(source)
        .build();
  }
}
