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
package org.smartdata.metastore.dao;

import org.junit.Before;
import org.junit.Test;
import org.smartdata.metastore.TestDaoBase;
import org.smartdata.metastore.queries.sort.ClusterSortField;
import org.smartdata.metastore.transaction.TransactionRunner;
import org.smartdata.model.ClusterInfo;
import org.smartdata.model.ClusterStatus;
import org.smartdata.model.request.ClusterSearchRequest;
import org.springframework.dao.DuplicateKeyException;

import java.time.Instant;
import java.util.Arrays;
import java.util.Collections;
import java.util.Optional;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.smartdata.metastore.dao.ReplicationTestData.CREATE_TIME;
import static org.smartdata.metastore.dao.ReplicationTestData.cluster;

public class TestClusterDao extends TestDaoBase {
  private ClusterDao clusterDao;

  @Before
  public void initDao() {
    clusterDao = daoProvider.clusterDao();
  }

  @Test
  public void testInsertAndGetById() {
    ClusterInfo cluster = cluster("backup").build();
    long id = clusterDao.insert(cluster);

    assertEquals(Optional.of(cluster.toBuilder().id(id).build()), clusterDao.getById(id));
    assertEquals(Optional.empty(), clusterDao.getById(id + 1));
  }

  @Test
  public void testInsertWithoutOptionalFields() {
    ClusterInfo cluster = cluster("backup")
        .hiveThriftUri(null)
        .hdfsNameservice(null)
        .build();
    long id = clusterDao.insert(cluster);

    assertEquals(Optional.of(cluster.toBuilder().id(id).build()), clusterDao.getById(id));
  }

  @Test
  public void testInsertWithDuplicateName() {
    clusterDao.insert(cluster("backup").build());

    assertThrows(DuplicateKeyException.class,
        () -> clusterDao.insert(cluster("backup").build()));
  }

  @Test
  public void testGetByIdForUpdate() throws Exception {
    long id = clusterDao.insert(cluster("backup").build());

    Optional<ClusterInfo> cluster = new TransactionRunner(metaStore.transactionManager())
        .inTransaction(() -> clusterDao.getByIdForUpdate(id));
    assertEquals(clusterDao.getById(id), cluster);
  }

  @Test
  public void testGetByIdForUpdateOutsideTransaction() {
    long id = clusterDao.insert(cluster("backup").build());

    assertThrows(IllegalStateException.class, () -> clusterDao.getByIdForUpdate(id));
  }

  @Test
  public void testUpdateSettings() {
    long id = clusterDao.insert(cluster("backup").build());
    long anotherId = clusterDao.insert(cluster("archive").build());

    ClusterInfo updatedCluster = cluster("backup_v2")
        .id(id)
        .hdfsUri("hdfs://backup_v2")
        // optional fields should be unset
        .hiveThriftUri(null)
        .hdfsNameservice(null)
        .updateTime(Instant.ofEpochMilli(2000L))
        .build();
    assertTrue(clusterDao.updateSettings(updatedCluster, ClusterStatus.ACTIVE));

    assertEquals(Optional.of(updatedCluster), clusterDao.getById(id));
    assertEquals("archive", clusterDao.getById(anotherId).map(ClusterInfo::getName).orElse(null));
  }

  @Test
  public void testUpdateSettingsStatusAndCreateTimeAreIgnored() {
    long id = clusterDao.insert(cluster("backup").build());

    ClusterInfo updatedCluster = cluster("backup")
        .id(id)
        .status(ClusterStatus.COMPLETED)
        .createTime(Instant.ofEpochMilli(5000L))
        .build();
    assertTrue(clusterDao.updateSettings(updatedCluster, ClusterStatus.ACTIVE));

    assertEquals(Optional.of(updatedCluster.toBuilder()
            .status(ClusterStatus.ACTIVE)
            .createTime(CREATE_TIME)
            .build()),
        clusterDao.getById(id));
  }

  @Test
  public void testUpdateSettingsWithUnexpectedStatus() {
    ClusterInfo cluster = cluster("backup")
        .status(ClusterStatus.COMPLETED)
        .build();
    long id = clusterDao.insert(cluster);

    assertFalse(clusterDao.updateSettings(
        cluster("backup_v2").id(id).build(), ClusterStatus.ACTIVE));

    assertEquals(Optional.of(cluster.toBuilder().id(id).build()), clusterDao.getById(id));
  }

  @Test
  public void testUpdateSettingsOfNonExistentCluster() {
    assertFalse(clusterDao.updateSettings(cluster("backup").id(1L).build(), ClusterStatus.ACTIVE));
  }

  @Test
  public void testUpdateSettingsWithDuplicateName() {
    clusterDao.insert(cluster("backup").build());
    long id = clusterDao.insert(cluster("archive").build());

    assertThrows(DuplicateKeyException.class,
        () -> clusterDao.updateSettings(cluster("backup").id(id).build(), ClusterStatus.ACTIVE));
  }

  @Test
  public void testUpdateStatus() {
    ClusterInfo cluster = cluster("backup").build();
    long id = clusterDao.insert(cluster);

    assertTrue(clusterDao.updateStatus(id, ClusterStatus.ACTIVE, ClusterStatus.COMPLETED,
        Instant.ofEpochMilli(2000L)));

    assertEquals(Optional.of(cluster.toBuilder()
            .id(id)
            .status(ClusterStatus.COMPLETED)
            .updateTime(Instant.ofEpochMilli(2000L))
            .build()),
        clusterDao.getById(id));
  }

  @Test
  public void testUpdateStatusWithUnexpectedStatus() {
    ClusterInfo cluster = cluster("backup")
        .status(ClusterStatus.COMPLETED)
        .build();
    long id = clusterDao.insert(cluster);

    assertFalse(clusterDao.updateStatus(id, ClusterStatus.ACTIVE, ClusterStatus.COMPLETED,
        Instant.ofEpochMilli(2000L)));

    assertEquals(Optional.of(cluster.toBuilder().id(id).build()), clusterDao.getById(id));
  }

  @Test
  public void testUpdateStatusOfNonExistentCluster() {
    assertFalse(clusterDao.updateStatus(1L, ClusterStatus.ACTIVE, ClusterStatus.COMPLETED,
        Instant.ofEpochMilli(2000L)));
  }

  @Test
  public void testSearch() {
    long backupId = clusterDao.insert(cluster("backup").build());
    long backupDrId = clusterDao.insert(cluster("backup_dr")
        .status(ClusterStatus.COMPLETED)
        .build());
    long archiveId = clusterDao.insert(cluster("archive").build());

    SearchableTestSupport<ClusterSearchRequest, ClusterInfo, ClusterSortField, Long>
        searchSupport = new SearchableTestSupport<>(
        clusterDao, ClusterSortField.ID, ClusterInfo::getId);

    searchSupport.testSearch(ClusterSearchRequest.noFilters(),
        backupId, backupDrId, archiveId);
    searchSupport.testSearch(ClusterSearchRequest.builder()
            .nameLike("BACKUP")
            .build(),
        backupId, backupDrId);
    searchSupport.testSearch(ClusterSearchRequest.builder()
            .statuses(Collections.singletonList(ClusterStatus.ACTIVE))
            .build(),
        backupId, archiveId);
    searchSupport.testSearch(ClusterSearchRequest.builder()
            .nameLike("backup")
            .statuses(Arrays.asList(ClusterStatus.ACTIVE, ClusterStatus.COMPLETED))
            .build(),
        backupId, backupDrId);
    searchSupport.testSearch(ClusterSearchRequest.builder()
        .nameLike("unknown")
        .build());
  }
}
