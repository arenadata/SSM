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
package org.smartdata.hive.action;

import org.apache.hadoop.hive.metastore.IMetaStoreClient;
import org.apache.hadoop.hive.metastore.TableType;
import org.apache.hadoop.hive.metastore.api.AlreadyExistsException;
import org.apache.hadoop.hive.metastore.api.ColumnStatistics;
import org.apache.hadoop.hive.metastore.api.ColumnStatisticsDesc;
import org.apache.hadoop.hive.metastore.api.Database;
import org.apache.hadoop.hive.metastore.api.Function;
import org.apache.hadoop.hive.metastore.api.InvalidObjectException;
import org.apache.hadoop.hive.metastore.api.InvalidOperationException;
import org.apache.hadoop.hive.metastore.api.MetaException;
import org.apache.hadoop.hive.metastore.api.NoSuchObjectException;
import org.apache.hadoop.hive.metastore.api.Partition;
import org.apache.hadoop.hive.metastore.api.SQLAllTableConstraints;
import org.apache.hadoop.hive.metastore.api.SQLPrimaryKey;
import org.apache.hadoop.hive.metastore.api.Table;
import org.apache.hadoop.hive.metastore.messaging.DropDatabaseMessage;
import org.apache.hadoop.hive.metastore.messaging.EventMessage;
import org.apache.hadoop.hive.metastore.messaging.MessageBuilder;
import org.apache.hadoop.hive.metastore.messaging.json.JSONMessageEncoder;
import org.junit.Test;
import org.smartdata.hive.EntityInfo;
import org.smartdata.hive.action.constraint.HmsCreateConstraintAction;
import org.smartdata.hive.action.constraint.HmsDropConstraintAction;
import org.smartdata.hive.action.db.HmsAlterDbAction;
import org.smartdata.hive.action.db.HmsCreateDbAction;
import org.smartdata.hive.action.db.HmsDropDbAction;
import org.smartdata.hive.action.function.HmsCreateFunctionAction;
import org.smartdata.hive.action.function.HmsDropFunctionAction;
import org.smartdata.hive.action.partition.HmsAlterPartitionAction;
import org.smartdata.hive.action.partition.HmsCreatePartitionAction;
import org.smartdata.hive.action.partition.HmsDropPartitionAction;
import org.smartdata.hive.action.stats.HmsAlterPartitionColumnStatsAction;
import org.smartdata.hive.action.stats.HmsAlterTableColumnStatsAction;
import org.smartdata.hive.action.stats.HmsDropTableColumnStatsAction;
import org.smartdata.hive.action.table.HmsAlterTableAction;
import org.smartdata.hive.action.table.HmsCreateTableAction;
import org.smartdata.hive.fetch.HiveEntity;

import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;
import static org.smartdata.hive.HiveEntityFactory.buildFunction;
import static org.smartdata.hive.HiveEntityFactory.buildPartitionWithLocation;
import static org.smartdata.hive.HiveEntityFactory.buildPrimaryKey;
import static org.smartdata.hive.HiveEntityFactory.buildTable;
import static org.smartdata.hive.NotificationEventFactory.newAddPartitionEvent;
import static org.smartdata.hive.NotificationEventFactory.newAlterDbEvent;
import static org.smartdata.hive.NotificationEventFactory.newAlterPartitionEvent;
import static org.smartdata.hive.NotificationEventFactory.newAlterTableEvent;
import static org.smartdata.hive.NotificationEventFactory.newCreateDbEvent;
import static org.smartdata.hive.NotificationEventFactory.newCreateTableEvent;
import static org.smartdata.hive.NotificationEventFactory.newDropDbEvent;
import static org.smartdata.hive.NotificationEventFactory.newDropPartitionEvent;
import static org.smartdata.hive.NotificationEventFactory.newRenameTableEvent;

public class HmsIdempotentActionsTest {
  private static final MessageBuilder MESSAGE_BUILDER = MessageBuilder.getInstance();
  private static final JSONMessageEncoder MESSAGE_ENCODER = new JSONMessageEncoder();
  private static final Table PARTITIONED_TABLE =
      buildTable("hive.db1.t1", TableType.EXTERNAL_TABLE, "/t1", "year");

  private final IMetaStoreClient client = mock(IMetaStoreClient.class);

  @Test
  public void testCreateDatabaseWithoutExtraCalls() throws Exception {
    assertTrue(run(new HmsCreateDbAction(), createDbMessage(), true));

    verify(client).createDatabase(any());
    verifyNoMoreCalls();
  }

  @Test
  public void testCreateExistingDatabase() throws Exception {
    doThrow(new AlreadyExistsException()).when(client).createDatabase(any());

    assertTrue(run(new HmsCreateDbAction(), createDbMessage(), true));
    verify(client).alterDatabase(eq("db1"), any(Database.class));

    assertFalse(run(new HmsCreateDbAction(), createDbMessage(), false));
    verify(client).alterDatabase(eq("db1"), any(Database.class));
  }

  @Test
  public void testAlterMissingDatabase() throws Exception {
    doThrow(new NoSuchObjectException()).when(client).alterDatabase(eq("db1"), any());
    when(client.getDatabase("db1")).thenThrow(new NoSuchObjectException());
    String message = newAlterDbEvent(1,
        new EntityInfo("hive.db1", "/before"), new EntityInfo("hive.db1", "/after")).getMessage();

    assertTrue(run(new HmsAlterDbAction(), message, true));
    assertFalse(run(new HmsAlterDbAction(), message, false));
  }

  @Test
  public void testDropMissingDatabase() throws Exception {
    HmsDropDbAction action = new HmsDropDbAction() {
      @Override
      protected boolean sourceDatabaseExists(DropDatabaseMessage message) {
        return false;
      }
    };

    assertTrue(run(action, newDropDbEvent(1, "hive.db1", "/warehouse/db1").getMessage(), true));

    verify(client).dropDatabase("db1", false, true, false);
  }

  @Test
  public void testCreateExistingTable() throws Exception {
    doThrow(new AlreadyExistsException()).when(client).createTable(any(Table.class));

    assertTrue(run(new HmsCreateTableAction(), createTableMessage(), true));
    verify(client).alter_table(eq("db1"), eq("t1"), any(Table.class));

    assertFalse(run(new HmsCreateTableAction(), createTableMessage(), false));
  }

  @Test
  public void testCreateExistingTableInRejectedState() throws Exception {
    doThrow(new AlreadyExistsException()).when(client).createTable(any(Table.class));
    doThrow(new InvalidOperationException("partition keys can not be changed."))
        .when(client).alter_table(eq("db1"), eq("t1"), any(Table.class));

    assertTrue(run(new HmsCreateTableAction(), createTableMessage(), true));
  }

  @Test
  public void testAlterTableWithoutExtraCalls() throws Exception {
    assertTrue(run(new HmsAlterTableAction(), alterTableMessage(), true));

    verify(client).alter_table(eq("db1"), eq("t1"), any(Table.class));
    verifyNoMoreCalls();
  }

  @Test
  public void testAlterMissingTable() throws Exception {
    doThrow(new InvalidOperationException("table db1.t1 doesn't exist"))
        .when(client).alter_table(eq("db1"), eq("t1"), any(Table.class));

    assertTrue(run(new HmsAlterTableAction(), alterTableMessage(), true));
    assertFalse(run(new HmsAlterTableAction(), alterTableMessage(), false));
  }

  @Test
  public void testAlterTableToRejectedState() throws Exception {
    doThrow(new InvalidOperationException("partition keys can not be changed."))
        .when(client).alter_table(eq("db1"), eq("t1"), any(Table.class));
    when(client.tableExists("db1", "t1")).thenReturn(true);

    assertTrue(run(new HmsAlterTableAction(), alterTableMessage(), true));
    assertFalse(run(new HmsAlterTableAction(), alterTableMessage(), false));
  }

  @Test
  public void testFailedCheckKeepsTheOriginalFailure() throws Exception {
    doThrow(new InvalidOperationException())
        .when(client).alter_table(eq("db1"), eq("t1"), any(Table.class));
    when(client.tableExists("db1", "t1")).thenThrow(new MetaException("unavailable"));

    assertFalse(run(new HmsAlterTableAction(), alterTableMessage(), true));
  }

  @Test
  public void testRenameToExistingTable() throws Exception {
    doThrow(new InvalidOperationException("new table db1.t2 already exists"))
        .when(client).alter_table(eq("db1"), eq("t1"), any(Table.class));
    when(client.tableExists("db1", "t1")).thenReturn(true);
    when(client.tableExists("db1", "t2")).thenReturn(true);

    assertTrue(run(new HmsAlterTableAction(),
        newRenameTableEvent(1, "hive.db1.t1", "hive.db1.t2").getMessage(), true));

    verify(client).dropTable("db1", "t1", false, true);
    verify(client).alter_table(eq("db1"), eq("t2"), any(Table.class));
  }

  @Test
  public void testRenameOfMissingTable() throws Exception {
    doThrow(new InvalidOperationException("table db1.t1 doesn't exist"))
        .when(client).alter_table(eq("db1"), eq("t1"), any(Table.class));
    when(client.tableExists("db1", "t2")).thenReturn(true);

    assertTrue(run(new HmsAlterTableAction(),
        newRenameTableEvent(1, "hive.db1.t1", "hive.db1.t2").getMessage(), true));

    verify(client, never()).dropTable(anyString(), anyString(), anyBoolean(), anyBoolean());
  }

  @Test
  public void testTruncateMissingTable() throws Exception {
    Table table = buildTable("hive.db1.t1", TableType.MANAGED_TABLE, "/t1");
    doThrow(new NoSuchObjectException()).when(client).truncateTable(any(), any());

    assertTrue(run(new HmsAlterTableAction(),
        serialize(MESSAGE_BUILDER.buildAlterTableMessage(table, table, true, 0L)), true));
  }

  @Test
  public void testCreateExistingFunction() throws Exception {
    doThrow(new AlreadyExistsException()).when(client).createFunction(any());

    assertTrue(run(new HmsCreateFunctionAction(), serialize(
        MESSAGE_BUILDER.buildCreateFunctionMessage(buildFunction("hive.db1.f1"))), true));

    verify(client).alterFunction(eq("db1"), eq("f1"), any(Function.class));
  }

  @Test
  public void testDropMissingFunction() throws Exception {
    doThrow(new NoSuchObjectException()).when(client).dropFunction("db1", "f1");
    String message = serialize(
        MESSAGE_BUILDER.buildDropFunctionMessage(buildFunction("hive.db1.f1")));

    assertTrue(run(new HmsDropFunctionAction(), message, true));
    assertFalse(run(new HmsDropFunctionAction(), message, false));
  }

  @Test
  public void testCreateExistingPartitions() throws Exception {
    when(client.add_partitions(anyList(), eq(true), eq(true))).thenReturn(
        Collections.singletonList(partition("1")));

    assertTrue(run(new HmsCreatePartitionAction(),
        newAddPartitionEvent(1, PARTITIONED_TABLE, partition("1"), partition("2")).getMessage(),
        true));

    verify(client).alter_partitions(eq("db1"), eq("t1"), argThat((List<Partition> partitions) ->
        partitions.size() == 1
            && partitions.get(0).getValues().equals(Collections.singletonList("2"))));
    verify(client, never()).add_partitions(anyList());
  }

  @Test
  public void testCreatePartitionsOfMissingTable() throws Exception {
    when(client.add_partitions(anyList(), eq(true), eq(true)))
        .thenThrow(new InvalidObjectException("table doesn't exist"));

    assertTrue(run(new HmsCreatePartitionAction(),
        newAddPartitionEvent(1, PARTITIONED_TABLE, partition("1")).getMessage(), true));

    verify(client, never()).alter_partitions(anyString(), anyString(), anyList());
  }

  @Test
  public void testCreatePartitionsWithoutFlag() throws Exception {
    assertTrue(run(new HmsCreatePartitionAction(),
        newAddPartitionEvent(1, PARTITIONED_TABLE, partition("1")).getMessage(), false));

    verify(client).add_partitions(anyList());
    verifyNoMoreCalls();
  }

  @Test
  public void testAlterMissingPartition() throws Exception {
    doThrow(new InvalidOperationException("alter is not possible"))
        .when(client).alter_partition(eq("db1"), eq("t1"), any(Partition.class));
    when(client.tableExists("db1", "t1")).thenReturn(true);
    when(client.getPartition("db1", "t1", Collections.singletonList("1")))
        .thenThrow(new NoSuchObjectException());
    String message = newAlterPartitionEvent(1, PARTITIONED_TABLE,
        partition("1"), buildPartitionWithLocation("hive.db1.t1", "/t1/new", "1")).getMessage();

    assertTrue(run(new HmsAlterPartitionAction(), message, true));
    assertFalse(run(new HmsAlterPartitionAction(), message, false));
  }

  @Test
  public void testRenameToExistingPartition() throws Exception {
    doThrow(new InvalidOperationException()).when(client).renamePartition(
        any(), eq("db1"), eq("t1"), eq(Collections.singletonList("1")), any(Partition.class),
        any());
    when(client.tableExists("db1", "t1")).thenReturn(true);
    when(client.getPartition("db1", "t1", Collections.singletonList("1")))
        .thenReturn(partition("1"));
    when(client.getPartition("db1", "t1", Collections.singletonList("2")))
        .thenReturn(partition("2"));

    assertTrue(run(new HmsAlterPartitionAction(), newAlterPartitionEvent(1, PARTITIONED_TABLE,
        partition("1"), partition("2")).getMessage(), true));

    verify(client).dropPartition("db1", "t1", Collections.singletonList("1"), false);
    verify(client).alter_partition(eq("db1"), eq("t1"), argThat((Partition partition) ->
        partition.getValues().equals(Collections.singletonList("2"))));
  }

  @Test
  public void testDropMissingPartition() throws Exception {
    when(client.dropPartition("db1", "t1", Collections.singletonList("1"), false))
        .thenThrow(new NoSuchObjectException());
    String message = newDropPartitionEvent(
        1, PARTITIONED_TABLE, partition("1"), partition("2")).getMessage();

    assertTrue(run(new HmsDropPartitionAction(), message, true));
    verify(client).dropPartition("db1", "t1", Collections.singletonList("2"), false);

    assertFalse(run(new HmsDropPartitionAction(), message, false));
  }

  @Test
  public void testCreateConstraintWithoutExtraCalls() throws Exception {
    assertTrue(run(new HmsCreateConstraintAction(), addPrimaryKeyMessage(), true,
        HmsCreateConstraintAction.TYPE, HiveEntity.PRIMARY_KEY.name()));

    verify(client).addPrimaryKey(any());
    verifyNoMoreCalls();
  }

  @Test
  public void testCreateExistingConstraint() throws Exception {
    doThrow(new InvalidObjectException("Constraint name already exists"))
        .when(client).addPrimaryKey(any());
    when(client.tableExists("db1", "t1")).thenReturn(true);
    SQLAllTableConstraints constraints = new SQLAllTableConstraints();
    constraints.setPrimaryKeys(Collections.singletonList(primaryKey()));
    when(client.getAllTableConstraints(any())).thenReturn(constraints);

    assertTrue(run(new HmsCreateConstraintAction(), addPrimaryKeyMessage(), true,
        HmsCreateConstraintAction.TYPE, HiveEntity.PRIMARY_KEY.name()));
    assertFalse(run(new HmsCreateConstraintAction(), addPrimaryKeyMessage(), false,
        HmsCreateConstraintAction.TYPE, HiveEntity.PRIMARY_KEY.name()));
  }

  @Test
  public void testCreateInvalidConstraint() throws Exception {
    doThrow(new InvalidObjectException("Column not found")).when(client).addPrimaryKey(any());
    when(client.tableExists("db1", "t1")).thenReturn(true);
    when(client.getAllTableConstraints(any())).thenReturn(new SQLAllTableConstraints());

    assertFalse(run(new HmsCreateConstraintAction(), addPrimaryKeyMessage(), true,
        HmsCreateConstraintAction.TYPE, HiveEntity.PRIMARY_KEY.name()));
  }

  @Test
  public void testDropMissingConstraint() throws Exception {
    doThrow(new NoSuchObjectException()).when(client).dropConstraint("db1", "t1", "pk");
    String message = serialize(MESSAGE_BUILDER.buildDropConstraintMessage("db1", "t1", "pk"));

    assertTrue(run(new HmsDropConstraintAction(), message, true));
    assertFalse(run(new HmsDropConstraintAction(), message, false));
  }

  @Test
  public void testUpdateStatsOfMissingTable() throws Exception {
    Table table = buildTable("hive.db1.t1", TableType.EXTERNAL_TABLE, "/t1");
    ColumnStatistics stats = new ColumnStatistics(
        new ColumnStatisticsDesc(true, "db1", "t1"), Collections.emptyList());
    when(client.updateTableColumnStatistics(any())).thenThrow(new NoSuchObjectException());

    assertTrue(run(new HmsAlterTableColumnStatsAction(), serialize(MESSAGE_BUILDER
        .buildUpdateTableColumnStatMessage(stats, table, Collections.emptyMap(), 0L)), true));
  }

  @Test
  public void testUpdateStatsOfMissingPartition() throws Exception {
    ColumnStatisticsDesc statsDesc = new ColumnStatisticsDesc(false, "db1", "t1");
    statsDesc.setPartName("year=1");
    ColumnStatistics stats = new ColumnStatistics(statsDesc, Collections.emptyList());
    when(client.updatePartitionColumnStatistics(any())).thenThrow(new NoSuchObjectException());
    when(client.getPartition("db1", "t1", "year=1")).thenThrow(new NoSuchObjectException());

    assertTrue(run(new HmsAlterPartitionColumnStatsAction(), serialize(MESSAGE_BUILDER
        .buildUpdatePartitionColumnStatMessage(stats, Collections.singletonList("1"),
            Collections.emptyMap(), PARTITIONED_TABLE, 0L)), true));
  }

  @Test
  public void testDropMissingStats() throws Exception {
    when(client.deleteTableColumnStatistics("db1", "t1", "c1", null))
        .thenThrow(new NoSuchObjectException());
    String message = serialize(MESSAGE_BUILDER.buildDeleteTableColumnStatMessage("db1", "c1"));

    assertTrue(run(new HmsDropTableColumnStatsAction(), message, true,
        HmsAction.TABLE_NAME, "t1"));
    assertFalse(run(new HmsDropTableColumnStatsAction(), message, false,
        HmsAction.TABLE_NAME, "t1"));
  }

  /** Returns whether the action succeeded. */
  private boolean run(HmsAction action, String message, boolean idempotent,
      String... extraArgs) {
    Map<String, String> args = new HashMap<>();
    args.put(HmsAction.DEST, "thrift://target-hive-metastore:9083/");
    args.put(HmsAction.EVENT_MESSAGE, message);
    args.put(HmsAction.EVENT_MESSAGE_FORMAT, MESSAGE_ENCODER.getMessageFormat());
    if (idempotent) {
      args.put(HmsAction.IDEMPOTENT, "");
    }
    for (int i = 0; i < extraArgs.length; i += 2) {
      args.put(extraArgs[i], extraArgs[i + 1]);
    }

    action.setMetastoreClientSupplier(() -> client);
    action.init(args);
    action.run();
    assertTrue(action.getActionStatus().isFinished());
    return action.getExpectedAfterRun();
  }

  /** The successful change costs no extra metastore calls, even if the action is idempotent. */
  private void verifyNoMoreCalls() {
    verify(client).close();
    verifyNoMoreInteractions(client);
  }

  private static String createDbMessage() {
    return newCreateDbEvent(1, "hive.db1", "/warehouse/db1").getMessage();
  }

  private static String createTableMessage() {
    return newCreateTableEvent(1, "hive.db1.t1", TableType.EXTERNAL_TABLE, "/external/t1")
        .getMessage();
  }

  private static String alterTableMessage() {
    return newAlterTableEvent(1, TableType.EXTERNAL_TABLE,
        new EntityInfo("hive.db1.t1", "/before"),
        new EntityInfo("hive.db1.t1", "/after")).getMessage();
  }

  private static String addPrimaryKeyMessage() {
    return serialize(MESSAGE_BUILDER.buildAddPrimaryKeyMessage(
        Collections.singletonList(primaryKey())));
  }

  private static SQLPrimaryKey primaryKey() {
    return buildPrimaryKey("hive.db1.t1", "id");
  }

  private static Partition partition(String value) {
    return buildPartitionWithLocation("hive.db1.t1", "/t1/" + value, value);
  }

  private static String serialize(EventMessage message) {
    return MESSAGE_ENCODER.getSerializer().serialize(message);
  }
}
