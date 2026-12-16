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
package org.smartdata.model.action;

import org.smartdata.model.ActionInfo;
import org.smartdata.model.CmdletInfo;
import org.smartdata.model.LaunchAction;
import org.smartdata.protocol.message.LaunchCmdlet;

import java.io.IOException;
import java.util.List;

public interface ActionScheduler {

  List<String> getSupportedActions();

  /**
   * Called when new action submitted to CmdletManager.
   *
   * @param cmdletInfo info about the cmdlet which the action belongs to
   * @param actionInfo
   * @param actionIndex index of the action in cmdlet,
   * @return acceptable if true, or discard
   * @throws IOException
   */
  boolean onSubmit(CmdletInfo cmdletInfo, ActionInfo actionInfo)
      throws IOException;

  /**
   * Trying to schedule an action for Dispatch.
   *
   * @param cmdletInfo
   * @param actionInfo
   * @param cmdlet
   * @param action
   * @param actionIndex
   * @return
   */
  ScheduleResult onSchedule(CmdletInfo cmdletInfo, ActionInfo actionInfo,
      LaunchCmdlet cmdlet, LaunchAction action);

  /**
   * Called after and an Cmdlet get scheduled.
   *
   * @param actionInfo
   * @param result
   */
  void postSchedule(CmdletInfo cmdletInfo, ActionInfo actionInfo, ScheduleResult result);

  /**
   *  Called just before dispatch for execution.
   *
   * @param action
   */
  void onPreDispatch(LaunchCmdlet cmdlet, LaunchAction action);

  /**
   *  Called when action finished execution.
   *
   * @param actionInfo
   */
  void onActionFinished(CmdletInfo cmdletInfo, ActionInfo actionInfo);

  /**
   * Called when the unfinished action is dropped with its cmdlet: the cmdlet is disabled
   * or deleted directly or with its rule. The action can be not scheduled, scheduled or running.
   * The scheduler should release the resources of the action, so its object can be resubmitted.
   */
  default void onActionCancelled(CmdletInfo cmdletInfo, ActionInfo actionInfo) {
  }

  /**
   * Called instead of {@link #onActionFinished}, when SSM stops the scheduled action.
   * The action can still be running, if its status won't be reported (its cmdlet is deleted).
   * Handled as finished by default to release the resources of the action.
   */
  default void onActionInterrupted(CmdletInfo cmdletInfo, ActionInfo actionInfo) {
    onActionFinished(cmdletInfo, actionInfo);
  }

  /**
   * Speculate whether timeout action is finished.
   */
  boolean isSuccessfulBySpeculation(ActionInfo actionInfo);

  /**
   * Recover status, e.g., lock status.
   */
  void recover(ActionInfo actionInfo);
  }
