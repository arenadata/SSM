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
package org.smartdata.server.engine;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.smartdata.SmartContext;
import org.smartdata.action.EchoAction;
import org.smartdata.cmdlet.parser.CmdletParser;
import org.smartdata.conf.SmartConf;
import org.smartdata.metastore.MetaStore;
import org.smartdata.model.ActionInfo;
import org.smartdata.model.CmdletDescriptor;
import org.smartdata.model.CmdletInfo;
import org.smartdata.model.CmdletState;
import org.smartdata.model.ExecutorType;
import org.smartdata.model.action.ActionSchedulerService;
import org.smartdata.protocol.message.ActionStatus;
import org.smartdata.protocol.message.LaunchCmdlet;
import org.smartdata.protocol.message.StatusReport;
import org.smartdata.security.AnonymousDefaultPrincipalProvider;
import org.smartdata.security.ThreadScopeSmartPrincipalManager;
import org.smartdata.server.cluster.NodeInfo;
import org.smartdata.server.engine.audit.AuditService;
import org.smartdata.server.engine.cmdlet.CmdletDispatcherHelper;
import org.smartdata.server.engine.cmdlet.CmdletExecutorService;
import org.smartdata.server.engine.message.AddNodeMessage;

import java.io.IOException;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.awaitility.Awaitility.await;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;
import static org.mockito.Mockito.mock;

public class TestCmdletCancellation {
  private static final long RULE_ID = 7L;

  private CmdletManager cmdletManager;
  private RecordingScheduler scheduler;
  // releases the resources only when the action is finished
  private FinishRecordingScheduler defaultScheduler;
  private RecordingExecutorService executorService;

  @Before
  public void init() throws Exception {
    CmdletDispatcherHelper.init();
    ServerContext context = new ServerContext(new SmartConf(), mock(MetaStore.class));
    cmdletManager = new CmdletManager(context, mock(AuditService.class),
        new ThreadScopeSmartPrincipalManager(new AnonymousDefaultPrincipalProvider()));
    cmdletManager.init();

    scheduler = new RecordingScheduler(context);
    cmdletManager.getSchedulers("echo").add(scheduler);
    defaultScheduler = new FinishRecordingScheduler(context);
    cmdletManager.getSchedulers("echo").add(defaultScheduler);
    executorService = new RecordingExecutorService(cmdletManager);
    cmdletManager.start();
    // replace the default local executor service
    cmdletManager.registerExecutorService(executorService);
  }

  @After
  public void stop() throws Exception {
    cmdletManager.stop();
  }

  @Test
  public void testCancelPendingCmdlets() throws Exception {
    // there are no executors, so the cmdlets aren't scheduled
    submit("first");
    submit("second");

    cmdletManager.deletePendingRuleCmdlets(RULE_ID);

    // later objects should be released first
    assertEquals(Arrays.asList("second", "first"), scheduler.cancelled);
    assertEquals(Collections.emptyList(), scheduler.finished);
    // the actions haven't been scheduled, so they don't hold any resources
    assertEquals(Collections.emptyList(), defaultScheduler.finished);
  }

  @Test
  public void testSubmitCancelledCmdletAgain() throws Exception {
    long cmdletId = submit("message");
    cmdletManager.deletePendingRuleCmdlets(RULE_ID);

    assertNotEquals(-1L, submit("message"));
    await().until(() ->
        cmdletManager.getCmdletInfoHandler().getUnfinishedCmdlet(cmdletId) == null);
  }

  @Test
  public void testCancelStoppedCmdletAfterItsFailure() throws Exception {
    long cmdletId = submitRunning("message");

    cmdletManager.deletePendingRuleCmdlets(RULE_ID);
    assertEquals(Collections.singletonList(cmdletId), executorService.stopped);
    // the action can be still running
    assertEquals(Collections.emptyList(), scheduler.interrupted);

    reportFinished(cmdletId, new InterruptedException());
    assertEquals(Collections.singletonList("message"), scheduler.interrupted);
    assertEquals(Collections.emptyList(), scheduler.finished);
    // the interrupted action is handled as the finished one by default
    assertEquals(Collections.singletonList("message"), defaultScheduler.finished);
  }

  @Test
  public void testFinishStoppedCmdletAfterItsSuccess() throws Exception {
    long cmdletId = submitRunning("message");

    cmdletManager.deletePendingRuleCmdlets(RULE_ID);
    reportFinished(cmdletId, null);

    assertEquals(Collections.emptyList(), scheduler.cancelled);
    assertEquals(Collections.singletonList("message"), scheduler.finished);
  }

  @Test
  public void testFinishFailedCmdlet() throws Exception {
    long cmdletId = submitRunning("message");

    reportFinished(cmdletId, new IOException());

    assertEquals(Collections.emptyList(), scheduler.cancelled);
    assertEquals(Collections.singletonList("message"), scheduler.finished);
  }

  @Test
  public void testDeleteStoppedCmdletAfterItsFinalStatus() throws Exception {
    long cmdletId = submitRunning("message");
    cmdletManager.deletePendingRuleCmdlets(RULE_ID);
    reportFinished(cmdletId, new InterruptedException());

    // the cmdlet is still stopping, but its action has already been handled
    cmdletManager.deleteCmdlet(cmdletId);
    assertEquals(Collections.singletonList("message"), scheduler.interrupted);
    assertEquals(Collections.singletonList("message"), defaultScheduler.finished);
  }

  @Test
  public void testCancelDeletedCmdlets() throws Exception {
    long runningCmdletId = submitRunning("running");
    long finishedCmdletId = submitRunning("finished");
    reportFinished(finishedCmdletId, null);

    long runningActionId = getActionId(runningCmdletId);
    cmdletManager.deleteCmdlet(runningCmdletId);

    // the final status of the deleted cmdlet isn't tracked
    assertEquals(Collections.singletonList("running"), scheduler.interrupted);
    assertEquals(Collections.singletonList("finished"), scheduler.finished);
    assertEquals(Arrays.asList("finished", "running"), defaultScheduler.finished);

    // the late status of the deleted cmdlet doesn't change anything
    reportFinished(runningCmdletId, runningActionId, new InterruptedException());
    assertEquals(Collections.singletonList("running"), scheduler.interrupted);
    assertEquals(Arrays.asList("finished", "running"), defaultScheduler.finished);
  }

  private long submitRunning(String message) throws Exception {
    if (executorService.executed.isEmpty()) {
      CmdletDispatcherHelper.getInst().onAddNodeMessage(
          new AddNodeMessage(new NodeInfo("node", "localhost", ExecutorType.LOCAL) {
          }, 10));
    }
    long cmdletId = submit(message);
    await().until(() -> cmdletManager.getCmdletInfoHandler().getCmdletInfo(cmdletId)
        .getState() == CmdletState.DISPATCHED);
    return cmdletId;
  }

  private long submit(String message) throws Exception {
    CmdletDescriptor descriptor = new CmdletDescriptor(
        new CmdletParser().parse("echo -msg " + message));
    descriptor.setRuleId(RULE_ID);
    return cmdletManager.submitCmdlet(descriptor, "user");
  }

  private void reportFinished(long cmdletId, Throwable error) throws Exception {
    reportFinished(cmdletId, getActionId(cmdletId), error);
  }

  private void reportFinished(long cmdletId, long actionId, Throwable error) {
    cmdletManager.onStatusMessage(new StatusReport(Collections.singletonList(
        new ActionStatus(cmdletId, true, actionId, "", 1L, 2L, error, true))));
  }

  private long getActionId(long cmdletId) throws Exception {
    return cmdletManager.getCmdletInfoHandler()
        .getCmdletInfo(cmdletId).getActionIds().get(0);
  }

  private static class FinishRecordingScheduler extends ActionSchedulerService {
    protected final List<String> finished = new CopyOnWriteArrayList<>();

    FinishRecordingScheduler(SmartContext context) {
      super(context);
    }

    @Override
    public List<String> getSupportedActions() {
      return Collections.singletonList("echo");
    }

    @Override
    public void onActionFinished(CmdletInfo cmdletInfo, ActionInfo actionInfo) {
      finished.add(message(actionInfo));
    }

    @Override
    public void init() {
    }

    @Override
    public void start() {
    }

    @Override
    public void stop() {
    }

    static String message(ActionInfo actionInfo) {
      return actionInfo.getArgs().get(EchoAction.PRINT_MESSAGE);
    }
  }

  private static class RecordingScheduler extends FinishRecordingScheduler {
    private final List<String> cancelled = new CopyOnWriteArrayList<>();
    private final List<String> interrupted = new CopyOnWriteArrayList<>();

    RecordingScheduler(SmartContext context) {
      super(context);
    }

    @Override
    public void onActionCancelled(CmdletInfo cmdletInfo, ActionInfo actionInfo) {
      cancelled.add(message(actionInfo));
    }

    @Override
    public void onActionInterrupted(CmdletInfo cmdletInfo, ActionInfo actionInfo) {
      interrupted.add(message(actionInfo));
    }
  }

  private static class RecordingExecutorService extends CmdletExecutorService {
    private final List<Long> executed = new CopyOnWriteArrayList<>();
    private final List<Long> stopped = new CopyOnWriteArrayList<>();

    RecordingExecutorService(CmdletManager cmdletManager) {
      super(cmdletManager, ExecutorType.LOCAL);
    }

    @Override
    public boolean canAcceptMore() {
      return true;
    }

    @Override
    public String execute(LaunchCmdlet cmdlet) {
      executed.add(cmdlet.getCmdletId());
      return "node";
    }

    @Override
    public void stop(long cmdletId) {
      stopped.add(cmdletId);
    }

    @Override
    public void shutdown() {
    }

    @Override
    public int getNumNodes() {
      return 1;
    }

    @Override
    public List<NodeInfo> getNodesInfo() {
      return Collections.emptyList();
    }
  }
}
