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

import org.apache.hadoop.fs.FileSystem;
import org.apache.hadoop.fs.Path;
import org.apache.hadoop.hdfs.DFSTestUtil;
import org.apache.hadoop.hdfs.HdfsConfiguration;
import org.apache.hadoop.hdfs.MiniDFSCluster;
import org.awaitility.core.ConditionFactory;
import org.junit.After;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.smartdata.hive.catalog.HiveDatabaseInfo;
import org.smartdata.metastore.MetaStore;
import org.smartdata.model.ClusterInfo;
import org.smartdata.model.ClusterStatus;
import org.smartdata.model.replication.DataReplicationSettings;
import org.smartdata.model.replication.MetadataReplicationSettings;
import org.smartdata.model.replication.ReplicationPolicyInfo;
import org.smartdata.model.replication.ReplicationSchedule;
import org.smartdata.model.replication.ReplicationSource;
import org.smartdata.server.MiniSmartClusterHarness;

import java.time.Duration;
import java.time.Instant;
import java.util.Collections;

import static org.awaitility.Awaitility.await;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/**
 * Checks replication of the Hive database files between two HDFS clusters.
 */
public class TestDataReplicationPolicy extends MiniSmartClusterHarness {
  private static final String DB_PATH = "/warehouse/db1/";
  private static final Path NEIGHBOUR_FILE = new Path("/warehouse/db2/file");
  private static final int FILE_LENGTH = 100;
  private static final int BATCH_SIZE = 50;
  private static final ConditionFactory AWAIT = await().atMost(Duration.ofMinutes(2));

  @Rule
  public final TemporaryFolder targetClusterFolder = new TemporaryFolder();

  private MiniDFSCluster targetCluster;
  private FileSystem targetFs;
  private MetaStore metaStore;
  private ReplicationPolicyManager policyManager;

  @Before
  public void initTargetCluster() throws Exception {
    targetCluster = new MiniDFSCluster.Builder(
        new HdfsConfiguration(), targetClusterFolder.getRoot())
        .numDataNodes(1)
        .build();
    targetCluster.waitActive();
    targetFs = targetCluster.getFileSystem();

    waitTillSSMExitSafeMode();
    metaStore = ssm.getMetaStore();
    policyManager = ssm.getReplicationPolicyManager();
  }

  @After
  public void shutdownTargetCluster() {
    targetCluster.shutdown(true);
  }

  @Test(timeout = 600_000)
  public void testPolicyLifecycle() throws Exception {
    DFSTestUtil.createFile(dfs, NEIGHBOUR_FILE, FILE_LENGTH, (short) 1, 0L);
    createFiles("initial");
    long policyId = createPolicy();
    assertFalse(targetFs.exists(new Path(DB_PATH)));

    // stop the policy in the middle of the initial sync
    policyManager.startPolicy(policyId);
    AWAIT.until(() -> countReplicatedFiles("initial") > 0);
    policyManager.pausePolicy(policyId);
    createFiles("paused");
    assertNotTracked("paused");

    // both the interrupted files and the ones created during the pause should be replicated
    policyManager.startPolicy(policyId);
    AWAIT.until(() -> countReplicatedFiles("initial") == BATCH_SIZE
        && countReplicatedFiles("paused") == BATCH_SIZE);

    createFiles("active");
    dfs.delete(file("initial", 0), false);
    AWAIT.until(() -> countReplicatedFiles("active") == BATCH_SIZE
        && !targetFs.exists(file("initial", 0)));
    assertEquals(BATCH_SIZE - 1, countReplicatedFiles("initial"));

    // the directory itself and its files are replicated by the different rules,
    // so the directory shouldn't be created again by the changes preceding its deletion
    createFiles("dropped");
    dfs.delete(new Path(DB_PATH), true);
    AWAIT.until(() -> !targetFs.exists(new Path(DB_PATH)));
    AWAIT.until(() -> metaStore.getPendingDiff().isEmpty());
    assertFalse(targetFs.exists(new Path(DB_PATH)));
    // the parent of the replicated directory isn't synced
    assertFalse(targetFs.exists(NEIGHBOUR_FILE));

    policyManager.completePolicy(policyId);
    assertTrue(ssm.getRuleManager().listRulesInfo().isEmpty());
    createFiles("completed");
    assertNotTracked("completed");
  }

  private long createPolicy() throws Exception {
    long clusterId = metaStore.clusterDao().insert(ClusterInfo.builder()
        .name("target")
        .status(ClusterStatus.ACTIVE)
        .hdfsUri(targetFs.getUri().toString())
        .createTime(Instant.now())
        .updateTime(Instant.now())
        .build());
    metaStore.hiveDatabaseDao().upsert(HiveDatabaseInfo.builder()
        .name("db1")
        .location(dfs.getUri() + DB_PATH)
        .build());
    metaStore.hiveCatalogStateDao().markInitialized();

    return policyManager.createPolicy(ReplicationPolicyInfo.builder()
        .name("policy")
        .source(ReplicationSource.builder()
            .databases(Collections.singletonList("db1"))
            .build())
        .targetClusterId(clusterId)
        .dataReplication(DataReplicationSettings.builder().enabled(true).build())
        .metadataReplication(MetadataReplicationSettings.builder().enabled(false).build())
        .schedule(ReplicationSchedule.eventDriven())
        .build()).getId();
  }

  private void createFiles(String batch) throws Exception {
    for (int i = 0; i < BATCH_SIZE; i++) {
      DFSTestUtil.createFile(dfs, file(batch, i), FILE_LENGTH, (short) 1, i);
    }
    // wait until the files are fetched by SSM
    AWAIT.until(() -> metaStore.getFile(file(batch, BATCH_SIZE - 1).toString()) != null);
  }

  /**
   * Checks that the created files, which are already fetched by SSM, won't be replicated.
   */
  private void assertNotTracked(String batch) throws Exception {
    for (int i = 0; i < BATCH_SIZE; i++) {
      assertEquals(Collections.emptyList(),
          metaStore.getFileDiffsByFileName(file(batch, i).toString()));
    }
    assertEquals(0, countReplicatedFiles(batch));
  }

  private int countReplicatedFiles(String batch) throws Exception {
    int replicatedFiles = 0;
    for (int i = 0; i < BATCH_SIZE; i++) {
      Path file = file(batch, i);
      if (targetFs.exists(file) && targetFs.getFileStatus(file).getLen() == FILE_LENGTH) {
        replicatedFiles++;
      }
    }
    return replicatedFiles;
  }

  private static Path file(String batch, int index) {
    return new Path(DB_PATH + batch + "_" + index);
  }
}
