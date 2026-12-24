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

import lombok.Getter;
import lombok.Setter;
import org.apache.commons.lang3.tuple.ImmutablePair;
import org.apache.commons.lang3.tuple.Pair;
import org.apache.hadoop.hive.metastore.IMetaStoreClient;
import org.apache.hadoop.hive.metastore.api.AlreadyExistsException;
import org.apache.hadoop.hive.metastore.api.InvalidOperationException;
import org.apache.hadoop.hive.metastore.api.NoSuchObjectException;
import org.apache.hadoop.hive.metastore.api.StorageDescriptor;
import org.apache.hadoop.hive.metastore.api.Table;
import org.apache.hadoop.hive.metastore.messaging.EventMessage;
import org.apache.hadoop.hive.metastore.messaging.MessageDeserializer;
import org.apache.hadoop.hive.metastore.messaging.MessageFactory;
import org.apache.thrift.TException;
import org.smartdata.action.SmartAction;

import java.util.Optional;
import java.util.function.Supplier;

@Setter
public abstract class HmsAction extends SmartAction {
  public static final String DEST = "-dest";
  public static final String NAMESERVICE_RENAME = "-nameservice_rename";
  public static final String EVENT_MESSAGE = "-message";
  public static final String EVENT_MESSAGE_FORMAT = "-message_format";
  public static final String CASCADE = "-cascade";
  public static final String TABLE_NAME = "-table";
  /**
   * Lets the event be applied to the destination in any state, e.g. when the rule replays
   * the database history: a created entity that already exists is altered to the event state,
   * an entity renamed to an existing name replaces it, changes of missing entities and old
   * table states rejected by the metastore are skipped. The destination is checked only after
   * a failed change.
   */
  public static final String IDEMPOTENT = "-idempotent";

  // IMetaStoreClient is not thread-safe and therefore the default
  // cache-based MetaStoreClientProvider uses thread id as a part of a composite cache key.
  // So we have to use supplier here instead of a client itself to get the client for
  // the thread that executes the current action.
  protected Supplier<IMetaStoreClient> metastoreClientSupplier;
  @Getter(lazy = true)
  private final IMetaStoreClient metastoreClient = metastoreClientSupplier.get();

  protected MessageDeserializer messageDeserializer;

  @Override
  protected void preRun() throws Exception {
    super.preRun();
    this.messageDeserializer = MessageFactory
        .getInstance(getEventMessageFormat())
        .getDeserializer();
  }

  @SuppressWarnings("unchecked")
  protected <T extends EventMessage> T parseEventMessage(EventMessage.EventType hiveEventType) {
    return (T) messageDeserializer.getEventMessage(
        hiveEventType.name(),
        getEventMessage()
    );
  }

  protected boolean isCascade() {
    return getArguments().containsKey(CASCADE);
  }

  protected boolean isIdempotent() {
    return getArguments().containsKey(IDEMPOTENT);
  }

  /** Creates the entity or, if it exists and the action is idempotent, alters it. */
  protected void createOrAlter(String entity, MetastoreCall create, MetastoreCall alter)
      throws Exception {
    try {
      create.run();
      appendFormatLog("%s was successfully created", entity);
    } catch (AlreadyExistsException e) {
      if (!isIdempotent()) {
        throw e;
      }
      appendFormatLog("%s already exists, altering it to the event state", entity);
      alter.run();
    }
  }

  /**
   * Runs the change. If the metastore rejects it and the action is idempotent, the resolver
   * checks the destination state, so only failed changes pay for the extra calls.
   */
  protected void runIdempotently(MetastoreCall change, FailureResolver resolver)
      throws Exception {
    try {
      change.run();
    } catch (TException e) {
      if (!isIdempotent()) {
        throw e;
      }
      boolean resolved;
      try {
        resolved = resolver.resolve(e);
      } catch (Exception resolverError) {
        e.addSuppressed(resolverError);
        throw e;
      }
      if (!resolved) {
        throw e;
      }
    }
  }

  /** Runs the drop, skipping it if the entity is missing and the action is idempotent. */
  protected void dropIfExists(String entity, MetastoreCall drop) throws Exception {
    runIdempotently(drop, failure -> failure instanceof NoSuchObjectException
        && skip("%s doesn't exist", entity));
  }

  /** Logs why the change is skipped and returns true to end a {@link FailureResolver}. */
  protected boolean skip(String reasonFormat, Object... args) {
    appendFormatLog("Skipping, since " + reasonFormat, args);
    return true;
  }

  /** Alters the table, skipping the replayed state the metastore rejects. */
  protected void alterTableToEventState(String dbName, String tableName, Table table)
      throws Exception {
    runIdempotently(() -> getMetastoreClient().alter_table(dbName, tableName, table),
        failure -> skipRejectedTableState(failure, dbName, tableName));
  }

  /**
   * A replayed old state can be incompatible with the newer table, e.g. other partition keys
   * or column types. It's skipped, since later events bring the table up to date.
   */
  protected boolean skipRejectedTableState(TException failure, String dbName, String tableName) {
    return failure instanceof InvalidOperationException
        && skip("table %s.%s can't be altered to the event state: %s",
        dbName, tableName, failure.getMessage());
  }

  protected boolean tableExists(String dbName, String tableName) throws Exception {
    return getMetastoreClient().tableExists(dbName, tableName);
  }

  /** Whether the getter finds the entity, i.e. doesn't throw {@link NoSuchObjectException}. */
  protected static boolean found(MetastoreCall getter) throws Exception {
    try {
      getter.run();
      return true;
    } catch (NoSuchObjectException e) {
      return false;
    }
  }

  protected String renameNameService(String oldLocation) {
    return nameServiceToRename()
        .map(nameServices -> oldLocation.replace(
            nameServices.getLeft(), nameServices.getRight()))
        .orElse(oldLocation);
  }

  protected void renameNameService(StorageDescriptor storageDescriptor) {
    storageDescriptor.setLocation(
        renameNameService(storageDescriptor.getLocation())
    );
  }

  @Override
  protected void postRun() {
    super.postRun();
    // it's safe to close here, because the metastore client object is wrapped
    // with an HMS client cache proxy preventing it from real closing
    getMetastoreClient().close();
  }

  String getDestinationCluster() {
    return Optional.ofNullable(getArguments().get(DEST))
        .orElseThrow(() -> new IllegalArgumentException("No destination cluster provided"));
  }

  protected String getTableName() {
    return Optional.ofNullable(getArguments().get(TABLE_NAME))
        .orElseThrow(() -> new IllegalArgumentException("No table name provided"));
  }

  private Optional<Pair<String, String>> nameServiceToRename() {
    return Optional.ofNullable(getArguments().get(NAMESERVICE_RENAME))
        .map(str -> str.split(" "))
        .filter(names -> names.length == 2)
        .map(names -> ImmutablePair.of(names[0], names[1]));
  }

  private String getEventMessage() {
    return Optional.ofNullable(getArguments().get(EVENT_MESSAGE))
        .orElseThrow(() -> new IllegalArgumentException("No event message provided"));
  }

  private String getEventMessageFormat() {
    return Optional.ofNullable(getArguments().get(EVENT_MESSAGE_FORMAT))
        .orElseThrow(() -> new IllegalArgumentException("No event message format provided"));
  }

  @FunctionalInterface
  protected interface FailureResolver {
    /** Returns whether the failure is expected in the destination state and was handled. */
    boolean resolve(TException failure) throws Exception;
  }

  @FunctionalInterface
  protected interface MetastoreCall {
    void run() throws Exception;
  }
}
