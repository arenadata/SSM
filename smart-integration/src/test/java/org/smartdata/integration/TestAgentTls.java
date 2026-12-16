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
import org.apache.hadoop.fs.CommonConfigurationKeys;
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
import org.smartdata.conf.SmartConf;
import org.smartdata.integration.api.ClusterApiWrapper;
import org.smartdata.integration.api.CmdletsApiWrapper;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.URI;
import java.security.KeyStore;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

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
  // a rejected agent keeps retrying to connect, so the node must be absent during
  // several attempts (Akka gates a failed address for 5 seconds)
  private static final Duration REJECT_WAIT = Duration.ofSeconds(10);

  @Rule
  public TemporaryFolder temporaryFolder = new TemporaryFolder();

  private final AtomicReference<Throwable> agentFailure = new AtomicReference<>();
  private ClusterApiWrapper clusterApi;
  private CmdletsApiWrapper cmdletsApi;
  private SmartAgent agent;
  private Thread agentThread;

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
    conf.set(SMART_AGENT_SSL_SERVER_SUBJECT_PATTERN_KEY, SERVER_SUBJECT_PATTERN);
    conf.set(SMART_AGENT_SSL_AGENT_SUBJECT_PATTERN_KEY, AGENT_SUBJECT_PATTERN);
    // cmdlets must be executed by the agent only
    conf.setBoolean(SMART_ACTION_LOCAL_EXECUTION_DISABLED_KEY, true);
    return conf;
  }

  @After
  public void shutdownAgent() throws InterruptedException {
    if (agent != null) {
      agent.shutdown();
      // the actor system is terminated asynchronously, its port must be
      // released before another agent is started
      agentThread.join(TIMEOUT.toMillis());
      agent = null;
      assertFalse("SmartAgent is not stopped in " + TIMEOUT, agentThread.isAlive());
    }
    Throwable failure = agentFailure.getAndSet(null);
    if (failure != null) {
      throw new AssertionError("SmartAgent failed", failure);
    }
  }

  @Test
  public void testAgentRegistersAndExecutesCmdletOverTls() throws Exception {
    startAgent(agentConf(resource("agent.p12")));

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
  public void testPlainAgentIsRejected() throws Exception {
    SmartConf plainConf = agentConf(resource("agent.p12"));
    plainConf.setBoolean(SMART_AGENT_SSL_ENABLED_KEY, false);
    startAgent(plainConf);

    assertAgentRejected();
  }

  /**
   * The test CA has the trusted issuer's DN but a different key, so JSSE sends the chain.
   * When replacing the fixture, check the server log for a PKIX validation failure:
   * an empty client certificate chain would also prevent registration.
   */
  @Test
  public void testUntrustedAgentCertificateIsRejected() throws Exception {
    startAgent(agentConf(resource("untrusted.p12")));

    assertAgentRejected();
  }

  @Test
  public void testAgentWithServerCertificateIsRejected() throws Exception {
    // trusted certificate, but issued for the server
    startAgent(agentConf(resource("server.p12")));

    assertAgentRejected();
  }

  @Test
  public void testAgentKeyPasswordAndPasswordsFromCredentialProvider() throws Exception {
    SmartConf conf = agentConf(agentKeyStoreWithKeyPassword());
    // the passwords are stored only in the credential provider, and its path is set
    // in the Hadoop configuration of the agent, not in the configuration of SSM
    conf.unset(SMART_AGENT_SSL_AGENT_KEYSTORE_PASSWORD_KEY);
    conf.unset(SMART_AGENT_SSL_TRUSTSTORE_PASSWORD_KEY);
    conf.set(SMART_HADOOP_CONF_DIR_KEY, hadoopConfDir(passwordProvider(
        SMART_AGENT_SSL_AGENT_KEYSTORE_PASSWORD_KEY, PASSWORD,
        SMART_AGENT_SSL_AGENT_KEY_PASSWORD_KEY, KEY_PASSWORD,
        SMART_AGENT_SSL_TRUSTSTORE_PASSWORD_KEY, PASSWORD)));

    startAgent(conf);

    awaitAgentNode();
  }

  private SmartConf agentConf(String agentKeyStore) {
    // the agent changes 'smart.server.rpc.address' in its configuration,
    // so it must not share the configuration with the server
    SmartConf conf = new SmartConf();
    for (Map.Entry<String, String> entry : this.conf) {
      conf.set(entry.getKey(), entry.getValue());
    }
    conf.set(SMART_AGENT_SSL_AGENT_KEYSTORE_KEY, agentKeyStore);
    conf.set(SMART_AGENT_SSL_AGENT_KEYSTORE_PASSWORD_KEY, PASSWORD);
    conf.setInt(SMART_AGENT_HTTP_SERVER_PORT_KEY, AGENT_HTTP_PORT);
    return conf;
  }

  private void startAgent(SmartConf conf) throws IOException {
    SmartAgent started = SmartAgent.buildWith(conf);
    agent = started;
    agentThread = new Thread(started::start, "smart-agent");
    agentThread.setDaemon(true);
    // start() blocks until the agent is shut down, so its failure is only visible in the thread
    agentThread.setUncaughtExceptionHandler((thread, failure) -> agentFailure.set(failure));
    agentThread.start();
  }

  private void awaitAgentNode() {
    retryUntil(
        () -> clusterApi.getClusterNodes(),
        TestAgentTls::hasAgent,
        INTERVAL,
        TIMEOUT);
  }

  /**
   * Checks that the agent is not registered during {@link #REJECT_WAIT}. Since the agent
   * retries to connect, a properly configured agent is started afterwards to prove that
   * the server is still able to register an agent. The reason of the rejection is only
   * visible in the log of the server and is not checked.
   */
  private void assertAgentRejected() throws Exception {
    long deadline = System.currentTimeMillis() + REJECT_WAIT.toMillis();
    while (System.currentTimeMillis() < deadline) {
      assertFalse("Agent node must not be registered", hasAgent(clusterApi.getClusterNodes()));
      Thread.sleep(INTERVAL.toMillis());
    }

    shutdownAgent();
    startAgent(agentConf(resource("agent.p12")));
    awaitAgentNode();
  }

  private static boolean hasAgent(ClusterNodesDto nodes) {
    return agentNode(nodes) != null;
  }

  private static ClusterNodeDto agentNode(ClusterNodesDto nodes) {
    return nodes.getItems().stream()
        .filter(node -> "AGENT".equals(node.getExecutorType().getValue()))
        .findFirst()
        .orElse(null);
  }

  /** Copy of the agent key store in the JKS format with the key protected by its own password. */
  private String agentKeyStoreWithKeyPassword() throws Exception {
    KeyStore source = KeyStore.getInstance(new File(resource("agent.p12")), PASSWORD.toCharArray());
    KeyStore target = KeyStore.getInstance("JKS");
    target.load(null, null);
    target.setKeyEntry("agent",
        source.getKey("agent", PASSWORD.toCharArray()),
        KEY_PASSWORD.toCharArray(),
        source.getCertificateChain("agent"));

    File file = temporaryFolder.newFile("agent.jks");
    try (OutputStream outputStream = new FileOutputStream(file)) {
      target.store(outputStream, PASSWORD.toCharArray());
    }
    return file.getAbsolutePath();
  }

  /** Creates a JCEKS file with the given SSM password options and returns its URI. */
  private String passwordProvider(String... keysAndPasswords) throws Exception {
    File file = new File(temporaryFolder.newFolder(), "ssl.jceks");
    String providerPath = new URI("jceks", "file", file.toURI().getPath(), null).toString();
    Configuration providerConf = new Configuration();
    providerConf.set(CredentialProviderFactory.CREDENTIAL_PROVIDER_PATH, providerPath);
    CredentialProvider provider = CredentialProviderFactory.getProviders(providerConf).get(0);
    for (int i = 0; i < keysAndPasswords.length; i += 2) {
      provider.createCredentialEntry(keysAndPasswords[i], keysAndPasswords[i + 1].toCharArray());
    }
    provider.flush();
    return providerPath;
  }

  /** Hadoop configuration directory with the credential provider path in core-site.xml. */
  private String hadoopConfDir(String providerPath) throws IOException {
    File dir = temporaryFolder.newFolder("hadoop-conf");
    // the agent overrides its Hadoop properties with the ones from this directory
    String defaultFs = conf.get(CommonConfigurationKeys.FS_DEFAULT_NAME_KEY);
    Configuration coreSite = new Configuration(false);
    coreSite.set(CommonConfigurationKeys.FS_DEFAULT_NAME_KEY, defaultFs);
    coreSite.set(CredentialProviderFactory.CREDENTIAL_PROVIDER_PATH, providerPath);
    writeConfiguration(coreSite, new File(dir, "core-site.xml"));
    writeConfiguration(new Configuration(false), new File(dir, "hdfs-site.xml"));
    return dir.getAbsolutePath();
  }

  private static void writeConfiguration(Configuration configuration, File file)
      throws IOException {
    try (OutputStream outputStream = new FileOutputStream(file)) {
      configuration.writeXml(outputStream);
    }
  }

  private static String resource(String name) {
    return resourceAbsolutePath("agent-tls/" + name);
  }
}
