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
package org.smartdata.server.engine.cmdlet;

import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;
import org.smartdata.SmartContext;
import org.smartdata.action.ActionException;
import org.smartdata.conf.SmartConf;
import org.smartdata.hdfs.impersonation.DisabledUserImpersonationStrategy;
import org.smartdata.model.LaunchAction;
import org.smartdata.protocol.message.LaunchCmdlet;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

/**
 * Checks that {@link CmdletFactory}, the common execution boundary for the
 * local, Akka and Hazelcast cmdlet executors, refuses a cmdlet with an action
 * removed from the action registry like the insecure {@code exec} (ADH-9546).
 */
public class TestCmdletFactory {

  private static final String EXEC_ACTION = "exec";
  private static final long CMDLET_ID = 1L;
  private static final long ACTION_ID = 101L;
  private static final String CMDLET_OWNER = "user";

  private CmdletFactory factory;

  @Before
  public void createFactory() {
    factory = new CmdletFactory(new SmartContext(new SmartConf()),
        new DisabledUserImpersonationStrategy());
  }

  @After
  public void closeFactory() {
    factory.close();
  }

  @Test
  public void testExecCmdletIsRejected() {
    Map<String, String> args = new HashMap<>();
    args.put("-cmd", "ls");
    LaunchAction launchAction = new LaunchAction(ACTION_ID, EXEC_ACTION, args);
    LaunchCmdlet launchCmdlet = new LaunchCmdlet(CMDLET_ID,
        Collections.singletonList(launchAction), CMDLET_OWNER);

    Assert.assertThrows(ActionException.class, () -> factory.createCmdlet(launchCmdlet));
  }
}
