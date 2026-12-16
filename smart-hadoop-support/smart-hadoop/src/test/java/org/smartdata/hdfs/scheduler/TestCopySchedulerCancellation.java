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
package org.smartdata.hdfs.scheduler;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.smartdata.hdfs.action.HdfsAction;
import org.smartdata.metastore.MetaStore;
import org.smartdata.model.ActionInfo;
import org.smartdata.model.CmdletInfo;
import org.smartdata.model.FileDiff;
import org.smartdata.model.FileDiffState;
import org.smartdata.model.FileDiffType;

import java.io.IOException;
import java.util.List;
import java.util.Map;

import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

public class TestCopySchedulerCancellation {
  private static final String PATH = "/a/file";
  private static final long TIMEOUT_MS = 10_000L;

  private final MetaStore metaStore = mock(MetaStore.class);
  private final CmdletInfo cmdletInfo = CmdletInfo.builder().build();
  private CopyScheduler copyScheduler;

  @Before
  public void init() throws Exception {
    FileDiff fileDiff = new FileDiff(FileDiffType.METADATA, FileDiffState.PENDING);
    fileDiff.setDiffId(1L);
    fileDiff.setSrc(PATH);
    when(metaStore.getPendingDiff()).thenReturn(List.of(fileDiff));

    copyScheduler = new CopyScheduler(null, metaStore);
    copyScheduler.start();
    // the file diff is loaded, when the next iteration of the scheduler starts
    verify(metaStore, timeout(TIMEOUT_MS).atLeast(2)).getPendingDiff();
  }

  @After
  public void stop() throws Exception {
    copyScheduler.stop();
  }

  @Test
  public void testSubmitFileAfterCancellation() throws Exception {
    ActionInfo cancelledAction = syncAction(1L);
    assertTrue(copyScheduler.onSubmit(cmdletInfo, cancelledAction));
    // the file is locked by the submitted action
    assertThrows(IOException.class, () -> copyScheduler.onSubmit(cmdletInfo, syncAction(2L)));

    copyScheduler.onActionCancelled(cmdletInfo, cancelledAction);

    assertTrue(copyScheduler.onSubmit(cmdletInfo, syncAction(3L)));
  }

  private static ActionInfo syncAction(long actionId) {
    return ActionInfo.builder()
        .setActionId(actionId)
        .setActionName("sync")
        .setArgs(Map.of(HdfsAction.FILE_PATH, PATH))
        .build();
  }
}
