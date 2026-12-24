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
package org.smartdata.hive.action.constraint;

import lombok.Value;
import org.apache.hadoop.hive.metastore.Warehouse;
import org.apache.hadoop.hive.metastore.api.AllTableConstraintsRequest;
import org.apache.hadoop.hive.metastore.api.SQLAllTableConstraints;
import org.apache.hadoop.hive.metastore.api.SQLCheckConstraint;
import org.apache.hadoop.hive.metastore.api.SQLDefaultConstraint;
import org.apache.hadoop.hive.metastore.api.SQLForeignKey;
import org.apache.hadoop.hive.metastore.api.SQLNotNullConstraint;
import org.apache.hadoop.hive.metastore.api.SQLPrimaryKey;
import org.apache.hadoop.hive.metastore.api.SQLUniqueConstraint;
import org.apache.hadoop.hive.metastore.messaging.AddCheckConstraintMessage;
import org.apache.hadoop.hive.metastore.messaging.AddDefaultConstraintMessage;
import org.apache.hadoop.hive.metastore.messaging.AddForeignKeyMessage;
import org.apache.hadoop.hive.metastore.messaging.AddNotNullConstraintMessage;
import org.apache.hadoop.hive.metastore.messaging.AddPrimaryKeyMessage;
import org.apache.hadoop.hive.metastore.messaging.AddUniqueConstraintMessage;
import org.apache.hadoop.hive.metastore.messaging.EventMessage;
import org.smartdata.action.annotation.ActionSignature;
import org.smartdata.hive.action.HmsAction;
import org.smartdata.hive.fetch.HiveEntity;

import java.util.List;
import java.util.Optional;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.stream.Stream;

@ActionSignature(
    actionId = HmsCreateConstraintAction.NAME,
    displayName = HmsCreateConstraintAction.NAME,
    usage = HmsCreateConstraintAction.DEST + " $dest "
        + HmsCreateConstraintAction.TYPE + " $type "
        + HmsCreateConstraintAction.EVENT_MESSAGE + " $message "
)
public class HmsCreateConstraintAction extends HmsAction {
  public static final String NAME = "hms-create-constraint";
  public static final String TYPE = "-type";

  @Override
  protected void execute() throws Exception {
    HiveEntity constraintType = getConstraintType();
    switch (constraintType) {
      case PRIMARY_KEY:
        handlePrimaryKey();
        break;
      case FOREIGN_KEY:
        handleForeignKey();
        break;
      case UNIQUE_CONSTRAINT:
        handleUniqueConstraint();
        break;
      case NOT_NULL_CONSTRAINT:
        handleNotNullConstraint();
        break;
      case DEFAULT_CONSTRAINT:
        handleDefaultConstraint();
        break;
      case CHECK_CONSTRAINT:
        handleCheckConstraint();
        break;
      default:
        throw new IllegalArgumentException("Invalid constraint type: " + constraintType);
    }
  }

  private void handlePrimaryKey() throws Exception {
    AddPrimaryKeyMessage message = parseEventMessage(
        EventMessage.EventType.ADD_PRIMARYKEY);
    List<SQLPrimaryKey> constraints = message.getPrimaryKeys();

    addConstraint("primary key", () -> getMetastoreClient().addPrimaryKey(constraints),
        () -> new ConstraintName(constraints.get(0).getTable_db(),
            constraints.get(0).getTable_name(), constraints.get(0).getPk_name()));
  }

  private void handleForeignKey() throws Exception {
    AddForeignKeyMessage message = parseEventMessage(
        EventMessage.EventType.ADD_FOREIGNKEY);
    List<SQLForeignKey> constraints = message.getForeignKeys();

    addConstraint("foreign key", () -> getMetastoreClient().addForeignKey(constraints),
        () -> new ConstraintName(constraints.get(0).getFktable_db(),
            constraints.get(0).getFktable_name(), constraints.get(0).getFk_name()));
  }

  private void handleUniqueConstraint() throws Exception {
    AddUniqueConstraintMessage message = parseEventMessage(
        EventMessage.EventType.ADD_UNIQUECONSTRAINT);
    List<SQLUniqueConstraint> constraints = message.getUniqueConstraints();

    addConstraint("unique constraint", () -> getMetastoreClient().addUniqueConstraint(constraints),
        () -> new ConstraintName(constraints.get(0).getTable_db(),
            constraints.get(0).getTable_name(), constraints.get(0).getUk_name()));
  }

  private void handleNotNullConstraint() throws Exception {
    AddNotNullConstraintMessage message = parseEventMessage(
        EventMessage.EventType.ADD_NOTNULLCONSTRAINT);
    List<SQLNotNullConstraint> constraints = message.getNotNullConstraints();

    addConstraint("not null constraint",
        () -> getMetastoreClient().addNotNullConstraint(constraints),
        () -> new ConstraintName(constraints.get(0).getTable_db(),
            constraints.get(0).getTable_name(), constraints.get(0).getNn_name()));
  }

  private void handleDefaultConstraint() throws Exception {
    AddDefaultConstraintMessage message = parseEventMessage(
        EventMessage.EventType.ADD_DEFAULTCONSTRAINT);
    List<SQLDefaultConstraint> constraints = message.getDefaultConstraints();

    addConstraint("default constraint",
        () -> getMetastoreClient().addDefaultConstraint(constraints),
        () -> new ConstraintName(constraints.get(0).getTable_db(),
            constraints.get(0).getTable_name(), constraints.get(0).getDc_name()));
  }

  private void handleCheckConstraint() throws Exception {
    AddCheckConstraintMessage message = parseEventMessage(
        EventMessage.EventType.ADD_CHECKCONSTRAINT);
    List<SQLCheckConstraint> constraints = message.getCheckConstraints();

    addConstraint("check constraint", () -> getMetastoreClient().addCheckConstraint(constraints),
        () -> new ConstraintName(constraints.get(0).getTable_db(),
            constraints.get(0).getTable_name(), constraints.get(0).getDc_name()));
  }

  /**
   * Constraints can't be altered, so the existing one is kept if the action is idempotent.
   * The name is read only to resolve the failure.
   */
  private void addConstraint(String type, MetastoreCall add,
      Supplier<ConstraintName> nameSupplier) throws Exception {
    appendFormatLog("Creating %s", type);
    runIdempotently(add, failure -> {
      ConstraintName name = nameSupplier.get();
      if (!tableExists(name.getDbName(), name.getTableName())) {
        return skip("table %s.%s doesn't exist", name.getDbName(), name.getTableName());
      }
      return constraintExists(name)
          && skip("constraint %s already exists", name.getConstraintName());
    });
    appendLog("Constraint was successfully created");
  }

  private boolean constraintExists(ConstraintName name) throws Exception {
    SQLAllTableConstraints constraints = getMetastoreClient().getAllTableConstraints(
        new AllTableConstraintsRequest(
            name.getDbName(), name.getTableName(), Warehouse.DEFAULT_CATALOG_NAME));
    return Stream.of(
            names(constraints.getPrimaryKeys(), SQLPrimaryKey::getPk_name),
            names(constraints.getForeignKeys(), SQLForeignKey::getFk_name),
            names(constraints.getUniqueConstraints(), SQLUniqueConstraint::getUk_name),
            names(constraints.getNotNullConstraints(), SQLNotNullConstraint::getNn_name),
            names(constraints.getDefaultConstraints(), SQLDefaultConstraint::getDc_name),
            names(constraints.getCheckConstraints(), SQLCheckConstraint::getDc_name))
        .flatMap(Function.identity())
        .anyMatch(name.getConstraintName()::equalsIgnoreCase);
  }

  private static <T> Stream<String> names(List<T> constraints, Function<T, String> name) {
    return constraints == null ? Stream.empty() : constraints.stream().map(name);
  }

  @Value
  private static class ConstraintName {
    String dbName;
    String tableName;
    String constraintName;
  }

  private HiveEntity getConstraintType() {
    return Optional.ofNullable(getArguments().get(TYPE))
        .map(HiveEntity::valueOf)
        .orElseThrow(() -> new IllegalArgumentException("No operation type provided"));
  }
}
