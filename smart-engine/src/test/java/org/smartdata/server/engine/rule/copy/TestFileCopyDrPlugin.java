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
package org.smartdata.server.engine.rule.copy;

import org.junit.Before;
import org.junit.Test;
import org.smartdata.conf.SmartConf;
import org.smartdata.metastore.MetaStore;
import org.smartdata.model.FileDiff;
import org.smartdata.model.FileDiffState;
import org.smartdata.model.FileDiffType;
import org.smartdata.model.RuleInfo;
import org.smartdata.model.rule.RuleTranslationResult;
import org.smartdata.rule.parser.SmartRuleStringParser;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

public class TestFileCopyDrPlugin {
  private static final long BASE_SYNC_ID = 42L;

  private final MetaStore metaStore = mock(MetaStore.class);
  private final FileCopyDrPlugin plugin =
      new FileCopyDrPlugin(metaStore, FileCopyScheduleStrategy.ordered());
  private final RuleInfo ruleInfo = RuleInfo.builder().setId(1L).build();

  @Before
  public void setUp() throws Exception {
    when(metaStore.insertFileDiff(any())).thenReturn(BASE_SYNC_ID);
  }

  @Test
  public void testOneShotRuleWaitsForInitialSync() throws Exception {
    RuleTranslationResult translationResult = newRuleExecutor("sync -dest hdfs://ns2/data/");

    baseSyncState(FileDiffState.PENDING);
    assertFalse(plugin.isReadyForOneShotExecution(ruleInfo, translationResult));
    baseSyncState(FileDiffState.MERGED);
    assertFalse(plugin.isReadyForOneShotExecution(ruleInfo, translationResult));
    baseSyncState(FileDiffState.APPLIED);
    assertTrue(plugin.isReadyForOneShotExecution(ruleInfo, translationResult));
  }

  @Test
  public void testPurgedInitialSyncIsApplied() throws Exception {
    RuleTranslationResult translationResult = newRuleExecutor("sync -dest hdfs://ns2/data/");

    when(metaStore.getFileDiff(BASE_SYNC_ID)).thenReturn(null);
    assertTrue(plugin.isReadyForOneShotExecution(ruleInfo, translationResult));
  }

  @Test
  public void testRuleWithoutInitialSyncIsReady() throws Exception {
    RuleTranslationResult translationResult =
        newRuleExecutor("sync -dest hdfs://ns2/data/ -include DELETE");

    baseSyncState(FileDiffState.PENDING);
    assertTrue(plugin.isReadyForOneShotExecution(ruleInfo, translationResult));
  }

  private RuleTranslationResult newRuleExecutor(String action) throws Exception {
    RuleTranslationResult translationResult = new SmartRuleStringParser(
        "file: at now | path matches \"/data/*\" | " + action, null, new SmartConf())
        .translate();
    plugin.onNewRuleExecutor(ruleInfo, translationResult);
    return translationResult;
  }

  private void baseSyncState(FileDiffState state) throws Exception {
    FileDiff baseSync = new FileDiff(FileDiffType.BASESYNC, state);
    baseSync.setDiffId(BASE_SYNC_ID);
    when(metaStore.getFileDiff(BASE_SYNC_ID)).thenReturn(baseSync);
  }
}
