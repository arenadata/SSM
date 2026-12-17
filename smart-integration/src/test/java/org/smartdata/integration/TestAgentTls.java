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
package org.smartdata.integration;

import org.apache.hadoop.conf.Configuration;
import org.apache.hadoop.security.alias.CredentialProvider;
import org.apache.hadoop.security.alias.CredentialProviderFactory;
import org.junit.After;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.smartdata.agent.SmartAgent;
import org.smartdata.client.generated.model.ClusterNodeDto;
import org.smartdata.client.generated.model.ClusterNodesDto;
import org.smartdata.client.generated.model.CmdletDto;
import org.smartdata.client.generated.model.CmdletStateDto;
import org.smartdata.client.generated.model.ExecutorTypeDto;
import org.smartdata.conf.SmartConf;
import org.smartdata.integration.api.ClusterApiWrapper;
import org.smartdata.integration.api.CmdletsApiWrapper;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.Duration;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import static org.apache.hadoop.fs.CommonConfigurationKeys.FS_DEFAULT_NAME_KEY;
import static org.apache.hadoop.security.alias.CredentialProviderFactory.CREDENTIAL_PROVIDER_PATH;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.smartdata.conf.SmartConfKeys.SMART_ACTION_LOCAL_EXECUTION_DISABLED_KEY;
import static org.smartdata.conf.SmartConfKeys.SMART_AGENT_HTTP_SERVER_PORT_KEY;
import static org.smartdata.conf.SmartConfKeys.SMART_AGENT_SSL_AGENT_KEYSTORE_KEY;
import static org.smartdata.conf.SmartConfKeys.SMART_AGENT_SSL_AGENT_KEYSTORE_PASSWORD_KEY;
import static org.smartdata.conf.SmartConfKeys.SMART_AGENT_SSL_AGENT_KEY_PASSWORD_KEY;
import static org.smartdata.conf.SmartConfKeys.SMART_AGENT_SSL_AGENT_SUBJECT_PATTERN_KEY;
import static org.smartdata.conf.SmartConfKeys.SMART_AGENT_SSL_ENABLED_KEY;
import static org.smartdata.conf.SmartConfKeys.SMART_AGENT_SSL_SERVER_KEYSTORE_KEY;
import static org.smartdata.conf.SmartConfKeys.SMART_AGENT_SSL_SERVER_KEYSTORE_PASSWORD_KEY;
import static org.smartdata.conf.SmartConfKeys.SMART_AGENT_SSL_SERVER_SUBJECT_PATTERN_KEY;
import static org.smartdata.conf.SmartConfKeys.SMART_AGENT_SSL_SUBJECT_CHECK_ENABLED_KEY;
import static org.smartdata.conf.SmartConfKeys.SMART_AGENT_SSL_TRUSTSTORE_KEY;
import static org.smartdata.conf.SmartConfKeys.SMART_AGENT_SSL_TRUSTSTORE_PASSWORD_KEY;
import static org.smartdata.conf.SmartConfKeys.SMART_HADOOP_CONF_DIR_KEY;

public class TestAgentTls extends IntegrationTestBase {

  private static final String PASSWORD = "password";
  private static final String KEY_PASSWORD = "key-password";
  private static final String SERVER_SUBJECT_PATTERN = "CN=ssm-server,OU=SSM,O=Test";
  private static final String AGENT_SUBJECT_PATTERN = "CN=ssm-agent,OU=SSM,O=Test";
  // the default port 8081 is occupied by the REST server of SSM Server
  private static final int AGENT_HTTP_PORT = 18081;
  private static final String CMDLET = "sleep -ms 10";
  private static final Duration INTERVAL = Duration.ofMillis(500);
  private static final Duration TIMEOUT = Duration.ofSeconds(30);
  // Akka gates a failed address for 5 seconds. Allow time for a second attempt.
  private static final Duration REJECT_WAIT = Duration.ofSeconds(10);

  @Rule
  public TemporaryFolder temporaryFolder = new TemporaryFolder();

  private ClusterApiWrapper clusterApi;
  private CmdletsApiWrapper cmdletsApi;
  private SmartAgent agent;
  private FutureTask<Void> agentTask;

  @Before
  public void createApi() {
    clusterApi = new ClusterApiWrapper();
    cmdletsApi = new CmdletsApiWrapper();
  }

  @Override
  protected SmartConf withSsmServerOptions(SmartConf conf) {
    conf.setBoolean(SMART_AGENT_SSL_ENABLED_KEY, true);
    conf.setBoolean(SMART_AGENT_SSL_SUBJECT_CHECK_ENABLED_KEY, true);
    conf.set(SMART_AGENT_SSL_TRUSTSTORE_KEY, resource("truststore.p12"));
    conf.set(SMART_AGENT_SSL_TRUSTSTORE_PASSWORD_KEY, PASSWORD);
    conf.set(SMART_AGENT_SSL_SERVER_KEYSTORE_KEY, resource("server.p12"));
    conf.set(SMART_AGENT_SSL_SERVER_KEYSTORE_PASSWORD_KEY, PASSWORD);
    conf.set(SMART_AGENT_SSL_AGENT_SUBJECT_PATTERN_KEY, AGENT_SUBJECT_PATTERN);
    // cmdlets must be executed by the agent only
    conf.setBoolean(SMART_ACTION_LOCAL_EXECUTION_DISABLED_KEY, true);
    return conf;
  }

  @After
  public void shutdownAgent() throws Exception {
    if (agent != null) {
      agent.shutdown();
      agent = null;
      // start() returns once Akka releases its port. Also propagate any startup failure.
      agentTask.get(TIMEOUT.toMillis(), TimeUnit.MILLISECONDS);
    }
  }

  @Test
  public void testAgentRegistersAndExecutesCmdletOverTls() throws Exception {
    startAgent(agentConf());

    awaitAgentNode();

    CmdletDto cmdlet = cmdletsApi.waitTillCmdletFinished(CMDLET, INTERVAL, TIMEOUT);

    assertEquals(CmdletStateDto.DONE, cmdlet.getState());
    retryUntil(
        () -> clusterApi.getClusterNodes(),
        nodes -> {
          ClusterNodeDto node = agentNode(nodes);
          return node != null && node.getCmdletsExecuted() >= 1;
        },
        INTERVAL,
        TIMEOUT);
  }

  @Test
  public void testUntrustedAgentCertificateIsRejected() throws Exception {
    SmartConf conf = agentConf();
    conf.set(SMART_AGENT_SSL_AGENT_KEYSTORE_KEY, resource("untrusted.p12"));
    startAgent(conf);

    long start = System.nanoTime();
    retryUntil(
        clusterApi::getClusterNodes,
        nodes -> {
          assertFalse("Agent node must not be registered", hasAgent(nodes));
          return System.nanoTime() - start >= REJECT_WAIT.toNanos();
        },
        INTERVAL,
        TIMEOUT);

    // Change only the certificate and verify registration against the same master.
    shutdownAgent();
    conf.set(SMART_AGENT_SSL_AGENT_KEYSTORE_KEY, resource("agent.p12"));
    startAgent(conf);
    awaitAgentNode();
  }

  @Test
  public void testAgentKeyPasswordAndPasswordsFromCredentialProvider() throws Exception {
    SmartConf conf = agentConf();
    conf.set(SMART_AGENT_SSL_AGENT_KEYSTORE_KEY, agentKeyStoreWithKeyPassword());
    conf.unset(SMART_AGENT_SSL_AGENT_KEYSTORE_PASSWORD_KEY);
    conf.unset(SMART_AGENT_SSL_AGENT_KEY_PASSWORD_KEY);
    conf.unset(SMART_AGENT_SSL_TRUSTSTORE_PASSWORD_KEY);

    CredentialProvider provider = createHadoopCredentialProvider(conf);
    provider.createCredentialEntry(SMART_AGENT_SSL_AGENT_KEYSTORE_PASSWORD_KEY, PASSWORD.toCharArray());
    provider.createCredentialEntry(SMART_AGENT_SSL_AGENT_KEY_PASSWORD_KEY, KEY_PASSWORD.toCharArray());
    provider.createCredentialEntry(SMART_AGENT_SSL_TRUSTSTORE_PASSWORD_KEY, PASSWORD.toCharArray());
    provider.flush();

    startAgent(conf);

    awaitAgentNode();
  }

  private SmartConf agentConf() {
    // the agent changes 'smart.server.rpc.address' in its configuration,
    // so it must not share the configuration with the server
    SmartConf conf = new SmartConf();
    conf.addResource(this.conf);
    conf.unset(SMART_AGENT_SSL_SERVER_KEYSTORE_KEY);
    conf.unset(SMART_AGENT_SSL_SERVER_KEYSTORE_PASSWORD_KEY);
    conf.unset(SMART_AGENT_SSL_AGENT_SUBJECT_PATTERN_KEY);
    conf.set(SMART_AGENT_SSL_SERVER_SUBJECT_PATTERN_KEY, SERVER_SUBJECT_PATTERN);
    conf.set(SMART_AGENT_SSL_AGENT_KEYSTORE_KEY, resource("agent.p12"));
    conf.set(SMART_AGENT_SSL_AGENT_KEYSTORE_PASSWORD_KEY, PASSWORD);
    conf.setInt(SMART_AGENT_HTTP_SERVER_PORT_KEY, AGENT_HTTP_PORT);
    return conf;
  }

  private void startAgent(SmartConf conf) throws IOException {
    agent = SmartAgent.buildWith(conf);
    agentTask = new FutureTask<>(agent::start, null);
    Thread.ofPlatform().name("smart-agent").daemon().start(agentTask);

    // Registration can finish before the HTTP server starts. Don't shut down mid-startup.
    retryUntil(this::agentHttpReady, Boolean::booleanValue, INTERVAL, TIMEOUT);
  }

  private boolean agentHttpReady() {
    URI health = URI.create("http://localhost:" + AGENT_HTTP_PORT + "/actuator/health");
    try (InputStream ignored = health.toURL().openStream()) {
      return true;
    } catch (IOException e) {
      return false;
    }
  }

  private void awaitAgentNode() {
    retryUntil(
        () -> clusterApi.getClusterNodes(),
        TestAgentTls::hasAgent,
        INTERVAL,
        TIMEOUT);
  }

  private static boolean hasAgent(ClusterNodesDto nodes) {
    return agentNode(nodes) != null;
  }

  private static ClusterNodeDto agentNode(ClusterNodesDto nodes) {
    return nodes.getItems().stream()
        .filter(node -> node.getExecutorType() == ExecutorTypeDto.AGENT)
        .findFirst()
        .orElse(null);
  }

  private String agentKeyStoreWithKeyPassword() throws Exception {
    KeyStore source = KeyStore.getInstance(new File(resource("agent.p12")), PASSWORD.toCharArray());
    KeyStore target = KeyStore.getInstance("JKS");
    target.load(null, null);
    target.setKeyEntry("agent", source.getKey("agent", PASSWORD.toCharArray()),
        KEY_PASSWORD.toCharArray(), source.getCertificateChain("agent"));

    File file = temporaryFolder.newFile("agent.jks");
    try (OutputStream out = Files.newOutputStream(file.toPath())) {
      target.store(out, PASSWORD.toCharArray());
    }
    return file.getAbsolutePath();
  }

  private CredentialProvider createHadoopCredentialProvider(SmartConf conf) throws Exception {
    // The agent must load the provider from core-site.xml before initializing TLS.
    Path dir = temporaryFolder.getRoot().toPath();
    URI store = new URI("jceks", "file", dir.resolve("ssl.jceks").toString(), null);
    Configuration coreSite = new Configuration(false);
    coreSite.set(FS_DEFAULT_NAME_KEY, conf.get(FS_DEFAULT_NAME_KEY));
    coreSite.set(CREDENTIAL_PROVIDER_PATH, store.toString());

    try (OutputStream out = Files.newOutputStream(dir.resolve("core-site.xml"))) {
      coreSite.writeXml(out);
    }
    Files.writeString(dir.resolve("hdfs-site.xml"), "<configuration/>");
    conf.set(SMART_HADOOP_CONF_DIR_KEY, dir.toUri().toString());
    return CredentialProviderFactory.getProviders(coreSite).get(0);
  }

  private static String resource(String name) {
    return resourceAbsolutePath("agent-tls/" + name);
  }
}
