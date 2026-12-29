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

import lombok.Value;
import org.junit.Test;
import org.smartdata.exception.NotFoundException;
import org.smartdata.exception.StateTransitionException;
import org.smartdata.model.HiveOperation;
import org.smartdata.model.PreserveAttribute;
import org.smartdata.model.RuleInfo;
import org.smartdata.model.RuleState;
import org.smartdata.model.replication.DataReplicationSettings;
import org.smartdata.model.replication.MetadataReplicationSettings;
import org.smartdata.model.replication.ReplicationPolicyInfo;
import org.smartdata.model.replication.ReplicationPolicyRule;
import org.smartdata.model.replication.ReplicationRuleType;
import org.smartdata.model.replication.ReplicationSchedule;
import org.smartdata.model.replication.ReplicationScheduleType;
import org.smartdata.model.replication.ReplicationSource;
import org.smartdata.model.replication.SourceTable;
import org.smartdata.security.SmartPrincipal;

import java.io.IOException;
import java.time.Instant;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;

import static org.awaitility.Awaitility.await;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.smartdata.metastore.dao.ReplicationTestData.CREATE_TIME;
import static org.smartdata.metastore.dao.ReplicationTestData.policy;
import static org.smartdata.model.replication.ReplicationPolicyStatus.ACTIVE;
import static org.smartdata.model.replication.ReplicationPolicyStatus.COMPLETED;
import static org.smartdata.model.replication.ReplicationPolicyStatus.CREATED;
import static org.smartdata.model.replication.ReplicationPolicyStatus.PAUSED;
import static org.smartdata.model.replication.ReplicationRuleType.DATA;
import static org.smartdata.model.replication.ReplicationRuleType.METADATA;

public class TestReplicationPolicyRules extends ReplicationPolicyTestBase {

  @Test
  public void testCreateRulesAlongWithPolicy() throws Exception {
    addTable("db1", "external", "hdfs://ns1/external/db1");
    long policyId = createPolicy("sales", "db1");

    assertRules(policyId, RuleState.NEW,
        "METADATA db1",
        "DATA /external/db1/",
        "DATA /external/db1",
        "DATA /warehouse/db1/",
        "DATA /warehouse/db1");
    assertEquals("hms: name matches \"db1.*\" | hms-sync -dest thrift://backup:9083 -idempotent "
            + "-nameservice_rename \"ns1 backup\"",
        getRule(policyId, METADATA, "db1").getTextRepresentation());
    assertEquals("file: path matches \"/warehouse/db1/*\" | sync -dest hdfs://backup/warehouse/db1/ "
            + "-preserve owner,group,permissions",
        getRule(policyId, DATA, "/warehouse/db1/").getTextRepresentation());
  }

  @Test
  public void testDontCreatePolicyWithoutRules() throws Exception {
    addDatabase("s3_db", "s3a://bucket/db");

    assertThrows(IllegalArgumentException.class, () -> policyManager.createPolicy(
        policy("sales", clusterId, "s3_db")
            .metadataReplication(MetadataReplicationSettings.builder().enabled(false).build())
            .build()));

    assertEquals(0L, policyManager.getPoliciesInfo().getTotalPolicies());
    assertTrue(ruleManager.listRulesInfo().isEmpty());
  }

  @Test
  public void testChangeRuleStatesAlongWithPolicyStatus() throws Exception {
    long policyId = createPolicy("sales", "db1");
    Set<Long> ruleIds = getRuleIds(policyId);

    policyManager.startPolicy(policyId);
    assertRuleStates(policyId, RuleState.ACTIVE);
    // file changes are tracked only for the launched rules
    assertEquals(2, metaStore.listAllBackUpInfo().size());

    policyManager.pausePolicy(policyId);
    assertRuleStates(policyId, RuleState.DISABLED);
    assertTrue(metaStore.listAllBackUpInfo().isEmpty());

    policyManager.startPolicy(policyId);
    assertRuleStates(policyId, RuleState.ACTIVE);
    // the same rules are used, so the metadata replication continues from the last handled event
    assertEquals(ruleIds, getRuleIds(policyId));

    policyManager.completePolicy(policyId);
    assertEquals(COMPLETED, policyManager.getPolicy(policyId).getStatus());
    assertNoRules(policyId);
    assertTrue(metaStore.listAllBackUpInfo().isEmpty());
  }

  @Test
  public void testRulesAreExecutedOnBehalfOfPolicyOwner() throws Exception {
    principalManager.setCurrentPrincipal(new SmartPrincipal("owner"));
    long policyId = createPolicy("sales", "db1");

    principalManager.setCurrentPrincipal(new SmartPrincipal("another_user"));
    ReplicationPolicyInfo policy = policyManager.updatePolicy(
        policyId, policy("sales", clusterId, "db2").build());
    policyManager.startPolicy(policyId);
    principalManager.unsetCurrentPrincipal();

    assertEquals("owner", policy.getOwner());
    for (RuleInfo rule : ruleManager.listRulesInfo()) {
      assertEquals("owner", rule.getOwner());
    }
  }

  @Test
  public void testUpdateNotLaunchedPolicy() throws Exception {
    ReplicationPolicyInfo policy = policyManager.createPolicy(policy("sales", clusterId, "db1")
        .source(databases("db1", "db2"))
        .build());
    long policyId = policy.getId();
    Set<Long> ruleIds = getRuleIds(policyId);
    long db1RuleId = getRule(policyId, METADATA, "db1").getId();

    // rules don't depend on the name, description and tags
    policyManager.updatePolicy(policyId, policy.toBuilder()
        .name("renamed")
        .tags(Collections.singletonList("prod"))
        .build());
    assertEquals(ruleIds, getRuleIds(policyId));

    policyManager.updatePolicy(policyId, policy.toBuilder().source(databases("db1")).build());
    assertRules(policyId, RuleState.NEW,
        "METADATA db1", "DATA /warehouse/db1/", "DATA /warehouse/db1");
    // not changed rules are kept, the rest of them are deleted
    assertEquals(db1RuleId, getRule(policyId, METADATA, "db1").getId());
    assertEquals(3, ruleManager.listRulesInfo().size());

    // metadata rule can be replaced until the policy is launched
    policyManager.updatePolicy(policyId, withMetadataEvents(policy, HiveOperation.CREATE)
        .toBuilder().source(databases("db1")).build());
    assertTrue(getRule(policyId, METADATA, "db1").getTextRepresentation()
        .endsWith("-include CREATE"));
    assertEquals(3, ruleManager.listRulesInfo().size());
  }

  @Test
  public void testUpdatePausedPolicy() throws Exception {
    ReplicationPolicyInfo policy = policyManager.createPolicy(
        policy("sales", clusterId, "db1").build());
    long policyId = policy.getId();
    policyManager.startPolicy(policyId);
    policyManager.pausePolicy(policyId);
    long metadataRuleId = getRule(policyId, METADATA, "db1").getId();
    long dataRuleId = getRule(policyId, DATA, "/warehouse/db1/").getId();

    ReplicationPolicyInfo updatedPolicy = policyManager.updatePolicy(policyId, policy.toBuilder()
        .dataReplication(DataReplicationSettings.builder()
            .enabled(true)
            .preservedAttributes(EnumSet.of(PreserveAttribute.OWNER))
            .build())
        .build());

    assertEquals(PAUSED, updatedPolicy.getStatus());
    assertEquals(metadataRuleId, getRule(policyId, METADATA, "db1").getId());
    assertTrue(getRule(policyId, DATA, "/warehouse/db1/").getTextRepresentation()
        .endsWith("-preserve owner"));
    assertThrows(NotFoundException.class, () -> ruleManager.getRuleInfo(dataRuleId));

    // the new metadata rule continues the launched one from its last handled event
    daoProvider.hmsSyncProgressDao().upsert(Collections.singletonMap(metadataRuleId, 42L));
    ReplicationPolicyInfo narrowedPolicy = policyManager.updatePolicy(
        policyId, withMetadataEvents(updatedPolicy, HiveOperation.CREATE));
    long newMetadataRuleId = getRule(policyId, METADATA, "db1").getId();
    assertNotEquals(metadataRuleId, newMetadataRuleId);
    assertProgress(newMetadataRuleId, 42L);

    policyManager.startPolicy(policyId);
    assertRuleStates(policyId, RuleState.ACTIVE);
    assertProgress(newMetadataRuleId, 42L);

    // the rule including the events skipped by the launched rule starts from the beginning
    policyManager.pausePolicy(policyId);
    policyManager.updatePolicy(policyId, updatedPolicy);
    long widenedMetadataRuleId = getRule(policyId, METADATA, "db1").getId();
    assertNotEquals(newMetadataRuleId, widenedMetadataRuleId);
    assertNoProgress(widenedMetadataRuleId);
    assertFalse(getRule(policyId, METADATA, "db1").getTextRepresentation().contains("-include"));
  }

  @Test
  public void testUpdateSelectedTablesOfPausedPolicy() throws Exception {
    ReplicationPolicyInfo policy = policyManager.createPolicy(policy("sales", clusterId, "db1")
        .source(tables("db1", "clients", "sales"))
        .build());
    long policyId = policy.getId();
    policyManager.startPolicy(policyId);
    policyManager.pausePolicy(policyId);
    long metadataRuleId = getRule(policyId, METADATA, "db1").getId();
    daoProvider.hmsSyncProgressDao().upsert(Collections.singletonMap(metadataRuleId, 7L));

    ReplicationPolicyInfo narrowedPolicy = policyManager.updatePolicy(
        policyId, policy.toBuilder().source(tables("db1", "sales")).build());
    assertProgress(getRule(policyId, METADATA, "db1").getId(), 7L);

    // the rule replicating the tables skipped by the launched rule starts from the beginning
    for (ReplicationSource widenedSource : Arrays.asList(
        tables("db1", "clients", "sales"),
        databases("db1"),
        narrowedPolicy.getSource().toBuilder().tables(null).tableNameRegex("sal*").build())) {
      long launchedRuleId = getRule(policyId, METADATA, "db1").getId();
      daoProvider.hmsSyncProgressDao().upsert(Collections.singletonMap(launchedRuleId, 7L));

      policyManager.updatePolicy(
          policyId, narrowedPolicy.toBuilder().source(widenedSource).build());
      long widenedRuleId = getRule(policyId, METADATA, "db1").getId();
      assertNotEquals(launchedRuleId, widenedRuleId);
      assertNoProgress(widenedRuleId);

      policyManager.updatePolicy(policyId, narrowedPolicy);
    }
  }

  @Test
  public void testUpdateRulesOnLaunch() throws Exception {
    long policyId = createPolicy("sales", "db1");
    addTable("db1", "external", "hdfs://ns1/external/db1");
    addDatabase("db1", "hdfs://ns1/moved/db1");

    policyManager.startPolicy(policyId);

    // managed tables have kept their locations
    assertRules(policyId, RuleState.ACTIVE,
        "METADATA db1",
        "DATA /external/db1/",
        "DATA /external/db1",
        "DATA /moved/db1/",
        "DATA /moved/db1",
        "DATA /warehouse/db1/clients/",
        "DATA /warehouse/db1/clients",
        "DATA /warehouse/db1/sales/",
        "DATA /warehouse/db1/sales");
    assertEquals(9, ruleManager.listRulesInfo().size());
  }

  @Test
  public void testDontLaunchOverlappingPolicies() throws Exception {
    long policyId = createPolicy("sales", "db1");
    // standby policies are allowed
    long standbyPolicyId = createPolicy("standby", "db1");
    // table of another database inside the replicated directory
    addDatabase("nested", "hdfs://ns1/warehouse/db1/nested");
    long nestedPolicyId = createPolicy("nested", "nested");
    long anotherPolicyId = createPolicy("another", "db2");
    policyManager.startPolicy(policyId);

    assertLaunchFails(standbyPolicyId);
    assertLaunchFails(nestedPolicyId);
    policyManager.startPolicy(anotherPolicyId);

    policyManager.pausePolicy(policyId);
    policyManager.startPolicy(standbyPolicyId);
    assertRuleStates(standbyPolicyId, RuleState.ACTIVE);
    assertThrows(StateTransitionException.class, () -> policyManager.startPolicy(policyId));
    assertEquals(PAUSED, policyManager.getPolicy(policyId).getStatus());
  }

  @Test
  public void testLaunchMetadataPoliciesOfSameDatabase() throws Exception {
    for (String policyName : Arrays.asList("first", "second")) {
      long policyId = policyManager.createPolicy(policy(policyName, clusterId, "db1")
          .dataReplication(DataReplicationSettings.builder().enabled(false).build())
          .build()).getId();
      policyManager.startPolicy(policyId);
      assertRules(policyId, RuleState.ACTIVE, "METADATA db1");
    }
  }

  @Test
  public void testDontLaunchPolicyOverlappingWithUserRule() throws Exception {
    long policyId = createPolicy("sales", "db1");
    for (String pathPattern : Arrays.asList(
        "/warehouse/*", "/warehouse/d*", "/warehouse/db1", "/warehouse/db1/sales/*")) {
      long ruleId = ruleManager.submitRule(
          "file: path matches \"" + pathPattern + "\" | sync -dest hdfs://another/dir",
          RuleState.ACTIVE);
      assertLaunchFails(policyId);
      ruleManager.deleteRule(ruleId, true);
    }

    ruleManager.submitRule("file: path matches \"/warehouse/db\" | sync -dest hdfs://another/dir",
        RuleState.ACTIVE);
    ruleManager.submitRule("file: path matches \"/warehouse/db1/*\" | sync -dest hdfs://another/dir",
        RuleState.DISABLED);
    ruleManager.submitRule("file: path matches \"/warehouse/db1/*\" and age > 1000d | read",
        RuleState.ACTIVE);
    policyManager.startPolicy(policyId);
    assertRuleStates(policyId, RuleState.ACTIVE);
  }

  @Test
  public void testDontChangePolicyRulesDirectly() throws Exception {
    long policyId = createPolicy("sales", "db1");
    long ruleId = getRule(policyId, METADATA, "db1").getId();

    assertThrows(StateTransitionException.class, () -> ruleManager.activateRule(ruleId));
    assertThrows(StateTransitionException.class, () -> ruleManager.deleteRule(ruleId, true));
    assertRuleStates(policyId, RuleState.NEW);

    policyManager.startPolicy(policyId);
    assertThrows(StateTransitionException.class, () -> ruleManager.disableRule(ruleId, true));
    assertRuleStates(policyId, RuleState.ACTIVE);
  }

  @Test
  public void testFinishInterruptedLaunchAfterRestart() throws Exception {
    long policyId = createPolicy("sales", "db1");
    // SSM is stopped after the policy status is committed
    daoProvider.replicationPolicyDao().updateStatus(
        policyId, EnumSet.of(CREATED), ACTIVE, Instant.now());

    restart();
    assertRuleStates(policyId, RuleState.NEW);
    ruleSynchronizer.synchronizeAll();

    assertRuleStates(policyId, RuleState.ACTIVE);
    for (long ruleId : getRuleIds(policyId)) {
      assertEquals(RuleState.ACTIVE, ruleManager.getRuleInfo(ruleId).getState());
    }
  }

  @Test
  public void testFinishInterruptedCompletionAfterRestart() throws Exception {
    long policyId = createPolicy("sales", "db1");
    policyManager.startPolicy(policyId);
    // SSM is stopped after the policy status is committed
    daoProvider.replicationPolicyDao().updateStatus(
        policyId, EnumSet.of(ACTIVE), COMPLETED, Instant.now());
    daoProvider.replicationPolicyRuleDao().markObsolete(getRuleIds(policyId), Instant.now());

    restart();
    assertFalse(ruleManager.listRulesInfo().isEmpty());
    ruleSynchronizer.synchronizeAll();

    assertNoRules(policyId);
  }

  @Test
  public void testStoreLastRuleError() throws Exception {
    long policyId = createPolicy("sales", "db1");
    long ruleId = getRule(policyId, DATA, "/warehouse/db1").getId();
    policyManager.startPolicy(policyId);
    assertNull(policyManager.getPolicy(policyId).getLastRuleError());

    daoProvider.ruleDao().delete(ruleId);
    restart();
    ruleSynchronizer.synchronizeAll();

    // the rest of the rules are still running
    assertNotNull(policyManager.getPolicy(policyId).getLastRuleError());
    assertRuleStates(policyId, RuleState.ACTIVE);
    assertEquals(2, getRules(policyId).size());

    // missing rule is generated again
    policyManager.pausePolicy(policyId);
    policyManager.startPolicy(policyId);
    assertNull(policyManager.getPolicy(policyId).getLastRuleError());
    assertRules(policyId, RuleState.ACTIVE,
        "METADATA db1", "DATA /warehouse/db1/", "DATA /warehouse/db1");
  }

  @Test
  public void testPausePolicyWithNotDeletedObsoleteRule() throws Exception {
    long policyId = createPolicy("sales", "db1");
    policyManager.startPolicy(policyId);
    // obsolete rule, which can't be registered to be deleted
    long brokenRuleId = daoProvider.ruleDao().insert(RuleInfo.builder()
        .setRuleText("broken rule")
        .setState(RuleState.DISABLED)
        .build());
    daoProvider.replicationPolicyRuleDao().insert(ReplicationPolicyRule.builder()
        .ruleId(brokenRuleId)
        .policyId(policyId)
        .type(DATA)
        .source("/old/db1/")
        .obsoleteSince(Instant.now())
        .build());

    // the rules are stopped anyway
    policyManager.pausePolicy(policyId);
    assertNotNull(policyManager.getPolicy(policyId).getLastRuleError());
    assertRuleStates(policyId, RuleState.DISABLED);

    // but they aren't launched until the obsolete rule is deleted
    policyManager.startPolicy(policyId);
    assertRuleStates(policyId, RuleState.DISABLED);

    daoProvider.ruleDao().delete(brokenRuleId);
    ruleSynchronizer.synchronize(policyId);
    assertNull(policyManager.getPolicy(policyId).getLastRuleError());
    assertRuleStates(policyId, RuleState.ACTIVE);
  }

  @Test
  public void testRetryFailedDeletionOfRuleCmdlets() throws Exception {
    long policyId = createPolicy("sales", "db1");
    policyManager.startPolicy(policyId);
    long ruleId = getRule(policyId, METADATA, "db1").getId();
    doThrow(new IOException("Metastore is unavailable")).doNothing()
        .when(cmdletManager).deleteCmdletByRule(ruleId);

    policyManager.completePolicy(policyId);
    assertNotNull(policyManager.getPolicy(policyId).getLastRuleError());

    restart();
    ruleSynchronizer.synchronize(policyId);
    assertNull(policyManager.getPolicy(policyId).getLastRuleError());
    verify(cmdletManager, times(2)).deleteCmdletByRule(ruleId);
    assertNoRules(policyId);
  }

  @Test
  public void testExecuteOverdueSingleRun() throws Exception {
    long policyId = createOverdueSingleRunPolicy();

    policyManager.startPolicy(policyId);

    assertFinishedAfterChecks(getRule(policyId, METADATA, "db1").getId(), 1);
  }

  @Test
  public void testExecuteOverdueSingleRunAfterRestart() throws Exception {
    long ruleId = getRule(createOverdueSingleRunPolicy(), METADATA, "db1").getId();
    // SSM is stopped before the launched rule is executed
    daoProvider.ruleDao().update(ruleId, RuleState.ACTIVE.getValue());

    restart();

    assertFinishedAfterChecks(ruleId, 1);
  }

  @Test
  public void testSkipOverdueSingleRunOfUserRule() throws Exception {
    long ruleId = ruleManager.submitRule(
        "file: at \"2020-01-01 00:00:00\" | path matches \"/dir/*\" | read", RuleState.ACTIVE);

    assertFinishedAfterChecks(ruleId, 0);
  }

  @Test
  public void testDontLaunchPolicyAfterEndOfSchedule() throws Exception {
    long policyId = createMetadataPolicy(ReplicationSchedule.builder()
        .type(ReplicationScheduleType.EVERY)
        .intervalSeconds(60L)
        .endTime(CREATE_TIME)
        .build());

    assertLaunchFails(policyId);
  }

  @Test
  public void testKeepFinishedRulesOnPause() throws Exception {
    long policyId = createPolicy("sales", "db1");
    policyManager.startPolicy(policyId);
    long finishedRuleId = getRule(policyId, METADATA, "db1").getId();
    long runningRuleId = getRule(policyId, DATA, "/warehouse/db1/").getId();
    ruleManager.updateRuleInfo(finishedRuleId, RuleState.FINISHED, 1L, 1L, 1);

    policyManager.pausePolicy(policyId);

    // the finished rule can't submit its cmdlets again
    verify(cmdletManager, never()).deletePendingRuleCmdlets(finishedRuleId);
    verify(cmdletManager).deletePendingRuleCmdlets(runningRuleId);

    policyManager.startPolicy(policyId);
    assertEquals(RuleState.FINISHED, getRule(policyId, METADATA, "db1").getState());
    assertEquals(finishedRuleId, getRule(policyId, METADATA, "db1").getId());
    assertEquals(RuleState.ACTIVE, getRule(policyId, DATA, "/warehouse/db1/").getState());
  }

  @Test
  public void testGetRulesOfCompletedPolicy() throws Exception {
    long completedPolicyId = createPolicy("sales", "db1");
    long policyId = createPolicy("other", "db1");
    policyManager.completePolicy(completedPolicyId);

    assertTrue(getRules(completedPolicyId).isEmpty());
    assertEquals(3, getRules(policyId).size());
  }

  private void restart() throws Exception {
    ruleManager.stop();
    startRuleManager();
    policyManager = managerAt(Instant.now());
  }

  private long createPolicy(String name, String dbName) throws Exception {
    return policyManager.createPolicy(policy(name, clusterId, dbName).build()).getId();
  }

  private long createOverdueSingleRunPolicy() throws Exception {
    return createMetadataPolicy(ReplicationSchedule.builder()
        .type(ReplicationScheduleType.AT)
        .startTime(CREATE_TIME)
        .build());
  }

  /**
   * The skipped rule is finished without checks.
   */
  private void assertFinishedAfterChecks(long ruleId, long expectedChecks) throws Exception {
    await().until(() -> ruleManager.getRuleInfo(ruleId).getState() == RuleState.FINISHED);
    assertEquals(expectedChecks, ruleManager.getRuleInfo(ruleId).getNumChecked());
  }

  private long createMetadataPolicy(ReplicationSchedule schedule) throws Exception {
    return policyManager.createPolicy(policy("sales", clusterId, "db1")
        .dataReplication(DataReplicationSettings.builder().enabled(false).build())
        .schedule(schedule)
        .build()).getId();
  }

  private void assertLaunchFails(long policyId) throws Exception {
    assertThrows(StateTransitionException.class, () -> policyManager.startPolicy(policyId));
    assertEquals(CREATED, policyManager.getPolicy(policyId).getStatus());
    assertRuleStates(policyId, RuleState.NEW);
  }

  private void assertRules(
      long policyId, RuleState expectedState, String... expectedRules) throws Exception {
    assertEquals(new HashSet<>(Arrays.asList(expectedRules)), getRules(policyId).stream()
        .map(rule -> rule.getType() + " " + rule.getSource())
        .collect(Collectors.toSet()));
    assertEquals(expectedRules.length, getRules(policyId).size());
    assertRuleStates(policyId, expectedState);
  }

  private void assertRuleStates(long policyId, RuleState expectedState) throws Exception {
    assertEquals(EnumSet.of(expectedState), getRules(policyId).stream()
        .map(PolicyRule::getState)
        .collect(Collectors.toSet()));
  }

  private void assertNoRules(long policyId) throws Exception {
    assertTrue(getRules(policyId).isEmpty());
    assertTrue(daoProvider.replicationPolicyRuleDao().getByPolicyId(policyId).isEmpty());
    assertTrue(ruleManager.listRulesInfo().isEmpty());
    assertTrue(daoProvider.ruleDao().getAll().isEmpty());
  }

  /**
   * Returns the actual rules of the policy, without the rules missing in the metastore.
   */
  private List<PolicyRule> getRules(long policyId) {
    Map<Long, RuleInfo> rulesById = daoProvider.ruleDao().getAll().stream()
        .collect(Collectors.toMap(RuleInfo::getId, Function.identity()));
    return daoProvider.replicationPolicyRuleDao().getByPolicyId(policyId).stream()
        .filter(policyRule -> !policyRule.isObsolete()
            && rulesById.containsKey(policyRule.getRuleId()))
        .map(policyRule -> new PolicyRule(policyRule, rulesById.get(policyRule.getRuleId())))
        .collect(Collectors.toList());
  }

  private Set<Long> getRuleIds(long policyId) throws Exception {
    return getRules(policyId).stream()
        .map(PolicyRule::getId)
        .collect(Collectors.toSet());
  }

  private PolicyRule getRule(
      long policyId, ReplicationRuleType type, String source) throws Exception {
    return getRules(policyId).stream()
        .filter(rule -> rule.getType() == type && rule.getSource().equals(source))
        .findFirst()
        .orElseThrow(AssertionError::new);
  }

  private void assertProgress(long ruleId, long lastHandledEventId) {
    assertEquals(Optional.of(lastHandledEventId),
        daoProvider.hmsSyncProgressDao().getLastHandledEventId(ruleId));
  }

  private void assertNoProgress(long ruleId) {
    assertEquals(Optional.empty(), daoProvider.hmsSyncProgressDao().getLastHandledEventId(ruleId));
  }

  private static ReplicationSource tables(String dbName, String... tableNames) {
    return ReplicationSource.builder()
        .databases(Collections.singletonList(dbName))
        .tables(Arrays.stream(tableNames)
            .map(tableName -> SourceTable.of(dbName, tableName))
            .collect(Collectors.toList()))
        .build();
  }

  private static ReplicationSource databases(String... databases) {
    return ReplicationSource.builder()
        .databases(Arrays.asList(databases))
        .build();
  }

  private static ReplicationPolicyInfo withMetadataEvents(
      ReplicationPolicyInfo policy, HiveOperation event) {
    return policy.toBuilder()
        .metadataReplication(MetadataReplicationSettings.builder()
            .enabled(true)
            .events(EnumSet.of(event))
            .build())
        .build();
  }

  /**
   * Actual rule of the policy with its stored state and text.
   */
  @Value
  private static class PolicyRule {
    long id;
    ReplicationRuleType type;
    String source;
    RuleState state;
    String textRepresentation;

    PolicyRule(ReplicationPolicyRule policyRule, RuleInfo ruleInfo) {
      this.id = policyRule.getRuleId();
      this.type = policyRule.getType();
      this.source = policyRule.getSource();
      this.state = ruleInfo.getState();
      this.textRepresentation = ruleInfo.getRuleText();
    }
  }
}
