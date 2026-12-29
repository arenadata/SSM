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
package org.smartdata.server.engine.rule;

import org.junit.Before;
import org.junit.Test;
import org.smartdata.conf.SmartConf;
import org.smartdata.metastore.MetaStore;
import org.smartdata.metastore.MetaStoreException;
import org.smartdata.model.RuleInfo;
import org.smartdata.model.RuleState;
import org.smartdata.model.rule.RuleExecutorPlugin;
import org.smartdata.server.engine.RuleManager;

import java.util.Collections;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

public class TestRuleInfoRepo {
  private static final long RULE_ID = 1L;

  private MetaStore metaStore;
  private RuleExecutorPlugin plugin;
  private RuleManager ruleManager;
  private RuleInfoRepo ruleInfoRepo;

  @Before
  public void init() {
    metaStore = mock(MetaStore.class);
    plugin = mock(RuleExecutorPlugin.class);
    ruleManager = mock(RuleManager.class);
    RuleInfo ruleInfo = RuleInfo.builder()
        .setId(RULE_ID)
        .setRuleText("file: path matches \"/dir/*\" | read")
        .setState(RuleState.NEW)
        .build();
    ruleInfoRepo = new RuleInfoRepo(
        ruleInfo, metaStore, new SmartConf(), Collections.singletonList(plugin));
  }

  @Test
  public void testActivateRuleAfterFailedLaunch() throws Exception {
    doThrow(new IllegalStateException("Metastore is unavailable")).doNothing()
        .when(plugin).onNewRuleExecutor(any(), any());

    assertThrows(IllegalStateException.class, () -> ruleInfoRepo.activate(ruleManager));
    assertState(RuleState.NEW);
    verify(metaStore, never()).updateRuleState(anyLong(), any());
    // resources of the not launched executor are released
    verify(plugin).onRuleExecutorExit(any());

    assertNotNull(ruleInfoRepo.activate(ruleManager));
    assertState(RuleState.ACTIVE);
  }

  @Test
  public void testActivateRuleAfterFailedStateUpdate() throws Exception {
    failFirstStateUpdate(RuleState.ACTIVE);

    assertThrows(MetaStoreException.class, () -> ruleInfoRepo.activate(ruleManager));
    assertState(RuleState.NEW);
    // the executor isn't scheduled
    verify(plugin).onRuleExecutorExit(any());

    assertNotNull(ruleInfoRepo.activate(ruleManager));
    assertState(RuleState.ACTIVE);
  }

  @Test
  public void testDisableRuleAfterFailedStateUpdate() throws Exception {
    RuleExecutor ruleExecutor = ruleInfoRepo.activate(ruleManager);
    failFirstStateUpdate(RuleState.DISABLED);

    assertThrows(MetaStoreException.class, () -> ruleInfoRepo.disable());
    assertState(RuleState.ACTIVE);
    assertFalse(ruleExecutor.isExited());

    ruleInfoRepo.disable();
    assertState(RuleState.DISABLED);
    assertTrue(ruleExecutor.isExited());
  }

  @Test
  public void testActivateRunningRule() throws Exception {
    RuleExecutor ruleExecutor = ruleInfoRepo.activate(ruleManager);

    assertNull(ruleInfoRepo.activate(ruleManager));
    assertState(RuleState.ACTIVE);
    assertFalse(ruleExecutor.isExited());
  }

  private void failFirstStateUpdate(RuleState state) throws Exception {
    doThrow(new MetaStoreException("Metastore is unavailable")).doNothing()
        .when(metaStore).updateRuleState(RULE_ID, state);
  }

  private void assertState(RuleState expectedState) {
    assertEquals(expectedState, ruleInfoRepo.getRuleInfo().getState());
  }
}
