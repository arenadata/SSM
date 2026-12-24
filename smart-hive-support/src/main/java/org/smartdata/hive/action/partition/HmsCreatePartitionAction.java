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
package org.smartdata.hive.action.partition;

import org.apache.hadoop.hive.metastore.api.Partition;
import org.apache.hadoop.hive.metastore.messaging.AddPartitionMessage;
import org.apache.hadoop.hive.metastore.messaging.EventMessage;
import org.apache.thrift.TException;
import org.smartdata.action.annotation.ActionSignature;
import org.smartdata.hive.action.HmsAction;
import org.smartdata.hive.action.constraint.HmsCreateConstraintAction;

import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.StreamSupport;

@ActionSignature(
    actionId = HmsCreatePartitionAction.NAME,
    displayName = HmsCreatePartitionAction.NAME,
    usage = HmsCreatePartitionAction.DEST + " $dest "
        + HmsCreatePartitionAction.NAMESERVICE_RENAME + " $src_ns $trg_ns "
        + HmsCreateConstraintAction.EVENT_MESSAGE + " $message "
)
public class HmsCreatePartitionAction extends HmsAction {
  public static final String NAME = "hms-create-partition";

  @Override
  protected void execute() throws Exception {
    AddPartitionMessage message = parseEventMessage(
        EventMessage.EventType.ADD_PARTITION);

    appendFormatLog("Creating partitions for table %s", message.getTable());

    List<Partition> partitions = StreamSupport.stream(message.getPartitionObjs().spliterator(), false)
        .peek(partition -> renameNameService(partition.getSd()))
        .peek(partition -> appendLog("partition: " + partition.getValues()))
        .collect(Collectors.toList());

    if (isIdempotent()) {
      addMissingPartitions(message.getDB(), message.getTable(), partitions);
      return;
    }

    getMetastoreClient().add_partitions(partitions);

    appendLog("Partitions were successfully created");
  }

  /** Adds the missing partitions and alters the existing ones to the event state. */
  private void addMissingPartitions(
      String dbName, String tableName, List<Partition> partitions) throws Exception {
    List<Partition> added;
    try {
      added = Optional.ofNullable(getMetastoreClient().add_partitions(
              partitions,
              // ifNotExists
              true,
              // needResults
              true))
          .orElse(Collections.emptyList());
    } catch (TException e) {
      if (tableExists(dbName, tableName)) {
        throw e;
      }
      skip("table %s.%s doesn't exist", dbName, tableName);
      return;
    }
    Set<List<String>> addedValues = added.stream()
        .map(Partition::getValues)
        .collect(Collectors.toSet());
    List<Partition> existing = partitions.stream()
        .filter(partition -> !addedValues.contains(partition.getValues()))
        .collect(Collectors.toList());
    appendFormatLog("%d partitions were successfully created", added.size());

    if (!existing.isEmpty()) {
      getMetastoreClient().alter_partitions(dbName, tableName, existing);
      appendFormatLog("%d existing partitions were altered to the event state", existing.size());
    }
  }
}
