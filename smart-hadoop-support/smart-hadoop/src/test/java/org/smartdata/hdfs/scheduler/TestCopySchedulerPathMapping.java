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
package org.smartdata.hdfs.scheduler;

import org.junit.Test;
import org.smartdata.metastore.MetaStore;
import org.smartdata.metastore.MetaStoreException;
import org.smartdata.model.BackUpInfo;

import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

public class TestCopySchedulerPathMapping {
  private final MetaStore metaStore = mock(MetaStore.class);
  private final CopyScheduler copyScheduler = new CopyScheduler(null, metaStore);

  @Test
  public void testMapPathInSourceDirectory() {
    assertEquals("hdfs://ns2/a/x",
        copyScheduler.toTargetPath("/a/x", "/a/", "hdfs://ns2/a/"));
  }

  @Test
  public void testMapPathByRuleOfSameTargetCluster() throws Exception {
    when(metaStore.listAllBackUpInfo()).thenReturn(List.of(
        new BackUpInfo(1, "/a/", "hdfs://ns2/a/", 0),
        new BackUpInfo(2, "/b/", "hdfs://ns3/b/", 0),
        new BackUpInfo(3, "/b/", "hdfs://ns2/b/", 0)));

    assertEquals("hdfs://ns2/b/x",
        copyScheduler.toTargetPath("/b/x", "/a/", "hdfs://ns2/a/"));
  }

  @Test
  public void testPathIsNotMappedWithoutRuleOfSameTargetCluster() throws Exception {
    when(metaStore.listAllBackUpInfo()).thenReturn(List.of(
        new BackUpInfo(1, "/a/", "hdfs://ns2/a/", 0),
        new BackUpInfo(2, "/b/", "hdfs://ns3/b/", 0)));

    assertEquals("/b/x", copyScheduler.toTargetPath("/b/x", "/a/", "hdfs://ns2/a/"));
    assertEquals("/c/x", copyScheduler.toTargetPath("/c/x", "/a/", "hdfs://ns2/a/"));
  }

  @Test
  public void testPathIsNotMappedOnMetastoreError() throws Exception {
    when(metaStore.listAllBackUpInfo()).thenThrow(new MetaStoreException("error"));

    assertEquals("/b/x", copyScheduler.toTargetPath("/b/x", "/a/", "hdfs://ns2/a/"));
  }
}
