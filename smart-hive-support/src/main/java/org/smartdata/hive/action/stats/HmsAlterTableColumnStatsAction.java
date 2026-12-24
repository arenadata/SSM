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
package org.smartdata.hive.action.stats;

import org.apache.hadoop.hive.metastore.api.ColumnStatistics;
import org.apache.hadoop.hive.metastore.messaging.EventMessage;
import org.apache.hadoop.hive.metastore.messaging.UpdateTableColumnStatMessage;
import org.smartdata.action.annotation.ActionSignature;
import org.smartdata.hive.action.HmsAction;
import org.smartdata.hive.action.constraint.HmsCreateConstraintAction;

@ActionSignature(
    actionId = HmsAlterTableColumnStatsAction.NAME,
    displayName = HmsAlterTableColumnStatsAction.NAME,
    usage = HmsAlterTableColumnStatsAction.DEST + " $dest "
        + HmsCreateConstraintAction.EVENT_MESSAGE + " message "
)
public class HmsAlterTableColumnStatsAction extends HmsAction {
  public static final String NAME = "hms-alter-table-column-stats";

  @Override
  protected void execute() throws Exception {
    UpdateTableColumnStatMessage message = parseEventMessage(
        EventMessage.EventType.UPDATE_TABLE_COLUMN_STAT);
    ColumnStatistics columnStatistics = message.getColumnStatistics();

    appendFormatLog("Updating column stats of table %s.%s",
        message.getDB(), columnStatistics.getStatsDesc().getTableName());

    String tableName = columnStatistics.getStatsDesc().getTableName();
    runIdempotently(
        () -> getMetastoreClient().updateTableColumnStatistics(columnStatistics),
        failure -> !tableExists(message.getDB(), tableName)
            && skip("table %s.%s doesn't exist", message.getDB(), tableName));

    appendLog("Table column stats were successfully updated");
  }
}
