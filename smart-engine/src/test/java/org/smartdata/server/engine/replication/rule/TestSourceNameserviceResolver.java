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
package org.smartdata.server.engine.replication.rule;

import org.apache.hadoop.conf.Configuration;
import org.junit.Test;

import java.io.IOException;

import static org.apache.hadoop.fs.CommonConfigurationKeysPublic.FS_DEFAULT_NAME_KEY;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;
import static org.smartdata.conf.SmartConfKeys.SMART_DFS_NAMENODE_RPCSERVER_KEY;

public class TestSourceNameserviceResolver {
  private final Configuration conf = new Configuration(false);
  private final SourceNameserviceResolver resolver = new SourceNameserviceResolver(conf);

  @Test
  public void testPreferDefaultFileSystem() throws Exception {
    conf.set(FS_DEFAULT_NAME_KEY, "hdfs://ns1");
    conf.set(SMART_DFS_NAMENODE_RPCSERVER_KEY, "hdfs://namenode:8020");

    assertEquals("ns1", resolver.resolve());
  }

  @Test
  public void testResolveByNamenodeAddress() throws Exception {
    conf.set(FS_DEFAULT_NAME_KEY, "file:///");
    conf.set(SMART_DFS_NAMENODE_RPCSERVER_KEY, "hdfs://namenode:8020");

    assertEquals("namenode:8020", resolver.resolve());
  }

  @Test
  public void testMissingNameservice() {
    conf.set(FS_DEFAULT_NAME_KEY, "file:///");
    assertThrows(IOException.class, resolver::resolve);

    conf.set(SMART_DFS_NAMENODE_RPCSERVER_KEY, "namenode:8020");
    assertThrows(IOException.class, resolver::resolve);
  }
}
