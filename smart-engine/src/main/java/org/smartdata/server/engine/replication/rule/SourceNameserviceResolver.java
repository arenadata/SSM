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

import lombok.RequiredArgsConstructor;
import org.apache.hadoop.conf.Configuration;
import org.apache.hadoop.fs.FileSystem;
import org.smartdata.hdfs.HadoopUtil;

import java.io.IOException;
import java.net.URI;

import static org.apache.hadoop.hdfs.protocol.HdfsConstants.HDFS_URI_SCHEME;

/**
 * Resolves the nameservice of the source HDFS managed by SSM.
 */
@RequiredArgsConstructor
public class SourceNameserviceResolver {
  private final Configuration conf;

  /**
   * Hive locations are resolved against the default file system, so its nameservice is preferred
   * over the namenode address, which differs from it without HA.
   */
  public String resolve() throws IOException {
    URI defaultFsUri = FileSystem.getDefaultUri(conf);
    URI sourceUri = isHdfsUri(defaultFsUri) ? defaultFsUri : HadoopUtil.getNameNodeUri(conf);
    if (!isHdfsUri(sourceUri)) {
      throw new IOException("Error resolving nameservice of the source HDFS from " + sourceUri);
    }
    return sourceUri.getAuthority();
  }

  private static boolean isHdfsUri(URI uri) {
    return HDFS_URI_SCHEME.equals(uri.getScheme()) && uri.getAuthority() != null;
  }
}
