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
package org.smartdata.server.engine.replication;

import org.junit.After;
import org.junit.Before;
import org.smartdata.conf.SmartConf;
import org.smartdata.hive.catalog.HiveDatabaseInfo;
import org.smartdata.hive.catalog.HiveTableInfo;
import org.smartdata.metastore.TestDaoBase;
import org.smartdata.security.AnonymousDefaultPrincipalProvider;
import org.smartdata.security.SmartPrincipalManager;
import org.smartdata.security.ThreadScopeSmartPrincipalManager;
import org.smartdata.server.engine.ClusterManager;
import org.smartdata.server.engine.CmdletManager;
import org.smartdata.server.engine.HiveCatalogManager;
import org.smartdata.server.engine.RuleManager;
import org.smartdata.server.engine.ServerContext;
import org.smartdata.server.engine.audit.AuditService;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.apache.hadoop.fs.CommonConfigurationKeysPublic.FS_DEFAULT_NAME_KEY;
import static org.mockito.Mockito.mock;
import static org.smartdata.metastore.dao.ReplicationTestData.CREATE_TIME;
import static org.smartdata.metastore.dao.ReplicationTestData.cluster;

/**
 * Creates the policy manager with the real rule manager, the cluster and the source Hive catalog.
 */
public abstract class ReplicationPolicyTestBase extends TestDaoBase {
  protected ServerContext context;
  protected AuditService auditService;
  protected SmartPrincipalManager principalManager;
  protected ClusterManager clusterManager;
  protected CmdletManager cmdletManager;
  protected RuleManager ruleManager;
  protected ReplicationPolicyRuleSynchronizer ruleSynchronizer;
  protected ReplicationPolicyManager policyManager;
  protected long clusterId;

  @Before
  public void initPolicyManager() throws Exception {
    SmartConf conf = new SmartConf();
    conf.set(FS_DEFAULT_NAME_KEY, "hdfs://ns1");
    context = new ServerContext(conf, metaStore);
    auditService = new AuditService(
        daoProvider.userActivityDao(), metaStore.transactionManager());
    principalManager = new ThreadScopeSmartPrincipalManager(
        new AnonymousDefaultPrincipalProvider());
    clusterManager = new ClusterManager(daoProvider.clusterDao(), auditService, principalManager,
        Clock.fixed(CREATE_TIME, ZoneOffset.UTC));
    cmdletManager = mock(CmdletManager.class);
    startRuleManager();

    policyManager = managerAt(CREATE_TIME);
    clusterManager.addListener(policyManager);

    clusterId = daoProvider.clusterDao().insert(cluster("backup").build());
    daoProvider.hiveCatalogStateDao().markInitialized();
    for (String dbName : new String[]{"db1", "db2"}) {
      addDatabase(dbName, "hdfs://ns1/warehouse/" + dbName);
      for (String tableName : new String[]{"sales", "clients"}) {
        addTable(dbName, tableName, "hdfs://ns1/warehouse/" + dbName + "/" + tableName);
      }
    }
  }

  @After
  public void stopRuleManager() throws Exception {
    ruleManager.stop();
  }

  /**
   * Creates the rule manager, which loads the rules from the metastore, as after the SSM restart.
   */
  protected void startRuleManager() throws Exception {
    ruleManager = new RuleManager(
        context, null, cmdletManager, auditService, principalManager);
    ruleManager.init();
    ruleManager.start();
    ruleSynchronizer = new ReplicationPolicyRuleSynchronizer(
        context, ruleManager, principalManager);
  }

  protected ReplicationPolicyManager managerAt(Instant now) {
    return new ReplicationPolicyManager(context, clusterManager,
        new HiveCatalogManager(metaStore), ruleManager, ruleSynchronizer,
        auditService, principalManager, Clock.fixed(now, ZoneOffset.UTC));
  }

  protected void addDatabase(String dbName, String location) {
    daoProvider.hiveDatabaseDao().upsert(HiveDatabaseInfo.builder()
        .name(dbName)
        .location(location)
        .build());
  }

  protected void addTable(String dbName, String tableName, String location) {
    daoProvider.hiveTableDao().upsert(HiveTableInfo.builder()
        .dbName(dbName)
        .name(tableName)
        .location(location)
        .build());
  }
}
