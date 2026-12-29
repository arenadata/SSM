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
package org.smartdata.server.engine;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.smartdata.AbstractService;
import org.smartdata.action.ActionRegistry;
import org.smartdata.conf.SmartConfKeys;
import org.smartdata.exception.NotFoundException;
import org.smartdata.exception.SsmParseException;
import org.smartdata.exception.StateTransitionException;
import org.smartdata.hive.rule.HmsSyncOperationValidationPlugin;
import org.smartdata.hive.rule.HmsSyncRulePlugin;
import org.smartdata.metastore.MetaStore;
import org.smartdata.metastore.MetaStoreException;
import org.smartdata.metastore.dao.RuleDao;
import org.smartdata.metastore.dao.Searchable;
import org.smartdata.metastore.model.SearchResult;
import org.smartdata.metastore.queries.PageRequest;
import org.smartdata.metastore.queries.sort.RuleSortField;
import org.smartdata.model.CmdletDescriptor;
import org.smartdata.model.PathChecker;
import org.smartdata.model.RuleInfo;
import org.smartdata.model.RuleState;
import org.smartdata.model.RulesInfo;
import org.smartdata.model.replication.ReplicationPolicyRule;
import org.smartdata.model.request.RuleSearchRequest;
import org.smartdata.model.rule.RuleExecutorPlugin;
import org.smartdata.model.rule.RulePluginManager;
import org.smartdata.model.rule.RuleTranslationResult;
import org.smartdata.model.rule.TimeBasedScheduleInfo;
import org.smartdata.rule.parser.SmartRuleStringParser;
import org.smartdata.security.SmartPrincipalManager;
import org.smartdata.server.engine.audit.AuditService;
import org.smartdata.server.engine.audit.Auditable;
import org.smartdata.server.engine.audit.aspect.Audit;
import org.smartdata.server.engine.audit.aspect.AuditId;
import org.smartdata.server.engine.audit.aspect.ReturnsAuditId;
import org.smartdata.server.engine.rule.ErasureCodingPlugin;
import org.smartdata.server.engine.rule.ExecutorScheduler;
import org.smartdata.server.engine.rule.FileCopy2S3Plugin;
import org.smartdata.server.engine.rule.RuleExecutor;
import org.smartdata.server.engine.rule.RuleInfoHandler;
import org.smartdata.server.engine.rule.RuleInfoRepo;
import org.smartdata.server.engine.rule.SmallFilePlugin;
import org.smartdata.server.engine.rule.copy.FileCopyDrPlugin;
import org.smartdata.server.engine.rule.copy.FileCopyScheduleStrategy;
import org.smartdata.server.engine.rule.copy.SyncActionArgsValidationPlugin;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;

import static org.smartdata.model.WhitelistHelper.validatePathsCovered;
import static org.smartdata.model.audit.UserActivityObject.RULE;
import static org.smartdata.model.audit.UserActivityOperation.CREATE;
import static org.smartdata.model.audit.UserActivityOperation.DELETE;
import static org.smartdata.model.audit.UserActivityOperation.START;
import static org.smartdata.model.audit.UserActivityOperation.STOP;

/**
 * Manage and execute rules. We can have 'cache' here to decrease the needs to execute a SQL query.
 */
public class RuleManager
    extends AbstractService
    implements Auditable, Searchable<RuleSearchRequest, RuleInfo, RuleSortField> {

  public static final Logger LOG = LoggerFactory.getLogger(RuleManager.class.getName());

  private final ServerContext serverContext;
  private final StatesManager statesManager;
  private final CmdletManager cmdletManager;
  private final MetaStore metaStore;
  private final PathChecker pathChecker;

  private final AuditService auditService;
  private final SmartPrincipalManager smartPrincipalManager;
  private final RuleDao ruleDao;
  private final RuleInfoHandler ruleInfoHandler;
  private final List<RuleExecutorPlugin> executorPlugins;

  private volatile boolean isClosed = false;

  private final ConcurrentHashMap<Long, RuleInfoRepo> mapRules;

  public ExecutorScheduler execScheduler;

  public RuleManager(
      ServerContext context,
      StatesManager statesManager,
      CmdletManager cmdletManager,
      AuditService auditService,
      SmartPrincipalManager smartPrincipalManager) {
    super(context);

    int numExecutors =
        context
            .getConf()
            .getInt(
                SmartConfKeys.SMART_RULE_EXECUTORS_KEY, SmartConfKeys.SMART_RULE_EXECUTORS_DEFAULT);
    execScheduler = new ExecutorScheduler(numExecutors);

    this.mapRules = new ConcurrentHashMap<>();
    this.statesManager = statesManager;
    this.cmdletManager = cmdletManager;
    this.serverContext = context;
    this.auditService = auditService;
    this.smartPrincipalManager = smartPrincipalManager;
    this.metaStore = context.getMetaStore();
    this.ruleDao = metaStore.ruleDao();
    this.ruleInfoHandler = new RuleInfoHandler(ruleDao);
    this.pathChecker = new PathChecker(context.getConf());

    this.executorPlugins = Arrays.asList(
        new FileCopyDrPlugin(
            context.getMetaStore(), FileCopyScheduleStrategy.ordered()),
        new FileCopy2S3Plugin(),
        new SmallFilePlugin(context, cmdletManager),
        new HmsSyncRulePlugin(context.getMetaStore().hmsSyncProgressDao()),
        new ErasureCodingPlugin(context));
    SyncActionArgsValidationPlugin.register();
    HmsSyncOperationValidationPlugin.register();
  }

  public RuleInfo submitRule(String rule) throws IOException {
    long ruleId = submitRule(rule, RuleState.NEW);
    return mapRules.get(ruleId).getRuleInfo();
  }

  /**
   * Submit a rule to RuleManger.
   */
  @ReturnsAuditId
  @Audit(objectType = RULE, operation = CREATE)
  public long submitRule(String rule, RuleState initState) throws IOException {
    LOG.debug("Received Rule -> [" + rule + "]");
    if (initState != RuleState.ACTIVE
        && initState != RuleState.DISABLED
        && initState != RuleState.NEW) {
      throw new IllegalArgumentException(
          "Invalid initState = "
              + initState
              + ", it MUST be one of ["
              + RuleState.ACTIVE
              + ", "
              + RuleState.NEW
              + ", "
              + RuleState.DISABLED
              + "]");
    }

    RuleTranslationResult translationResult = translateRule(rule);
    RuleInfo ruleInfo = validateAndInsertRule(rule, translationResult, initState,
        smartPrincipalManager.getCurrentPrincipal().getName());
    registerRule(ruleInfo, translationResult);
    return ruleInfo.getId();
  }

  /**
   * Validates and stores the policy rule in the {@link RuleState#NEW} state. Only the metastore is
   * modified, so it can be called in a transaction. The rule is usable after {@link
   * #registerPolicyRule} is called once the transaction is committed.
   *
   * @param owner user, on whose behalf the cmdlets of the rule are executed
   */
  @ReturnsAuditId
  @Audit(objectType = RULE, operation = CREATE)
  public long savePolicyRule(String rule, String owner) throws IOException {
    return validateAndInsertRule(rule, translateRule(rule), RuleState.NEW, owner).getId();
  }

  /**
   * Makes the saved rule available. Does nothing, if the rule is already registered.
   */
  public void registerPolicyRule(long ruleId) throws IOException {
    if (mapRules.containsKey(ruleId)) {
      return;
    }
    RuleInfo ruleInfo = metaStore.getRuleInfo(ruleId);
    if (ruleInfo == null) {
      throw new NotFoundException("Rule with ID = " + ruleId + " not found");
    }
    // translated first, so that an invalid rule isn't registered
    registerRule(ruleInfo, translateRule(ruleInfo.getRuleText()));
  }

  private RuleInfo validateAndInsertRule(String rule, RuleTranslationResult tr,
      RuleState initState, String owner) throws IOException {
    doCheckActions(tr.getCmdDescriptor());

    //check whitelist
    validatePathsCovered(tr.getPathPatterns(), pathChecker);

    RuleInfo ruleInfo = RuleInfo.builder()
        .setRuleText(rule)
        .setState(initState)
        .setOwner(owner)
        .build();

    RulePluginManager.onAddingNewRule(ruleInfo, tr);

    metaStore.insertNewRule(ruleInfo);
    return ruleInfo;
  }

  private void registerRule(RuleInfo ruleInfo, RuleTranslationResult translationResult)
      throws IOException {
    RuleInfoRepo infoRepo = new RuleInfoRepo(
        ruleInfo, metaStore, serverContext.getConf(), executorPlugins);
    mapRules.put(ruleInfo.getId(), infoRepo);
    submitRuleToScheduler(infoRepo.launchExecutor(this), false);

    RulePluginManager.onNewRuleAdded(ruleInfo, translationResult);
  }

  private void doCheckActions(CmdletDescriptor cd) throws IOException {
    StringBuilder error = new StringBuilder();
    for (int i = 0; i < cd.getActionSize(); i++) {
      if (!ActionRegistry.registeredAction(cd.getActionName(i))) {
        error.append("Action '").append(cd.getActionName(i)).append("' not supported.\n");
      }
    }
    if (error.length() > 0) {
      throw new SsmParseException(error.toString());
    }
  }

  public RuleTranslationResult translateRule(String rule) throws IOException {
    SmartRuleStringParser parser = new SmartRuleStringParser(rule, null, serverContext.getConf());
    return parser.translate();
  }

  public void checkRule(String rule) throws IOException {
    translateRule(rule);
  }

  public MetaStore getMetaStore() {
    return metaStore;
  }

  /**
   * Delete a rule in SSM. if dropPendingCmdlets equals false then the rule record will still be
   * kept in Table 'rules', the record will be deleted sometime later.
   *
   * @param dropPendingCmdlets pending cmdlets triggered by the rule will be discarded if true.
   */
  @Audit(objectType = RULE, operation = DELETE)
  public void deleteRule(@AuditId long ruleId, boolean dropPendingCmdlets) throws IOException {
    checkNotPolicyRule(ruleId);
    doDeleteRule(ruleId, dropPendingCmdlets);
  }

  /**
   * Deletes the rule of the replication policy along with its cmdlets.
   */
  @Audit(objectType = RULE, operation = DELETE)
  public void deletePolicyRule(@AuditId long ruleId) throws IOException {
    doDeleteRule(ruleId, true);
  }

  private void doDeleteRule(long ruleId, boolean dropPendingCmdlets) throws IOException {
    RuleInfoRepo infoRepo = checkIfExists(ruleId);
    // stopped first, so it can't submit new cmdlets while the old ones are deleted
    infoRepo.markDeleted();
    if (dropPendingCmdlets && getCmdletManager() != null) {
      getCmdletManager().deleteCmdletByRule(ruleId);
    }
    // removed last, so the deletion can be retried if it fails, even after a restart
    infoRepo.delete();
    mapRules.remove(ruleId);
  }

  @Audit(objectType = RULE, operation = START)
  public void activateRule(@AuditId long ruleId) throws IOException {
    checkNotPolicyRule(ruleId);
    submitRuleToScheduler(checkIfExists(ruleId).activate(this), false);
  }

  /**
   * Activates the rule of the replication policy. Its single run is executed immediately if the
   * policy is launched after the scheduled time.
   */
  @Audit(objectType = RULE, operation = START)
  public void activatePolicyRule(@AuditId long ruleId) throws IOException {
    submitRuleToScheduler(checkIfExists(ruleId).activate(this), true);
  }

  @Audit(objectType = RULE, operation = STOP)
  public void disableRule(@AuditId long ruleId, boolean dropPendingCmdlets) throws IOException {
    checkNotPolicyRule(ruleId);
    doDisableRule(ruleId, dropPendingCmdlets);
  }

  /**
   * Disables the rule of the replication policy and drops its unfinished cmdlets.
   */
  @Audit(objectType = RULE, operation = STOP)
  public void disablePolicyRule(@AuditId long ruleId) throws IOException {
    doDisableRule(ruleId, true);
  }

  private void doDisableRule(long ruleId, boolean dropPendingCmdlets) throws IOException {
    RuleInfoRepo infoRepo = checkIfExists(ruleId);
    infoRepo.disable();
    if (dropPendingCmdlets && getCmdletManager() != null) {
      getCmdletManager().deletePendingRuleCmdlets(ruleId);
    }
  }

  public RulesInfo getRulesInfo() {
    return ruleDao.getRulesInfo();
  }

  /**
   * Rules of the replication policies are changed only along with their policies.
   */
  private void checkNotPolicyRule(long ruleId) throws IOException {
    Optional<ReplicationPolicyRule> policyRule;
    try {
      policyRule = metaStore.replicationPolicyRuleDao().getByRuleId(ruleId);
    } catch (Exception e) {
      throw new MetaStoreException(e);
    }
    if (policyRule.isPresent()) {
      throw new StateTransitionException("Rule " + ruleId + " is managed by the replication policy "
          + policyRule.get().getPolicyId() + " and can be changed only along with it");
    }
  }

  private RuleInfoRepo checkIfExists(long ruleID) throws IOException {
    RuleInfoRepo infoRepo = mapRules.get(ruleID);
    if (infoRepo == null) {
      throw new NotFoundException("Rule with ID = " + ruleID + " not found");
    }
    return infoRepo;
  }

  public RuleInfo getRuleInfo(long ruleID) throws IOException {
    RuleInfoRepo infoRepo = checkIfExists(ruleID);
    return infoRepo.getRuleInfo();
  }

  public List<RuleInfo> listRulesInfo() {
    Collection<RuleInfoRepo> infoRepos = mapRules.values();
    List<RuleInfo> retInfos = new ArrayList<>();
    for (RuleInfoRepo infoRepo : infoRepos) {
      RuleInfo info = infoRepo.getRuleInfo();
      if (info.getState() != RuleState.DELETED) {
        retInfos.add(info);
      }
    }
    return retInfos;
  }

  public void updateRuleInfo(
      long ruleId, RuleState rs, long lastCheckTime, long checkedCount, int cmdletsGen)
      throws IOException {
    RuleInfoRepo infoRepo = checkIfExists(ruleId);
    infoRepo.updateRuleInfo(rs, lastCheckTime, checkedCount, cmdletsGen);
  }

  public boolean isClosed() {
    return isClosed;
  }

  public StatesManager getStatesManager() {
    return statesManager;
  }

  public CmdletManager getCmdletManager() {
    return cmdletManager;
  }

  /**
   * Init RuleManager, this includes: 1. Load related data from local storage or HDFS 2. Initial
   *
   */
  @Override
  public void init() throws IOException {
    LOG.info("Initializing ...");
    // Load rules table
    List<RuleInfo> rules;
    try {
      rules = metaStore.getRuleInfos();
    } catch (MetaStoreException e) {
      LOG.error("Can not load rules from database", e);
      return;
    }
    for (RuleInfo rule : rules) {
      mapRules.put(rule.getId(), new RuleInfoRepo(rule, metaStore, serverContext.getConf(), executorPlugins));
    }
    LOG.info("Initialized. Totally " + rules.size() + " rules loaded from DataBase.");
    if (LOG.isDebugEnabled()) {
      for (RuleInfo info : rules) {
        LOG.debug("\t" + info);
      }
    }
  }

  private boolean submitRuleToScheduler(RuleExecutor executor, boolean runOverdue) {
    if (executor == null || executor.isExited()) {
      return false;
    }
    execScheduler.addPeriodicityTask(executor, runOverdue);
    return true;
  }

  /** Start services. */
  @Override
  public void start() throws IOException {
    LOG.info("Starting ...");
    // after StateManager be ready

    // single runs of the policies could be interrupted or missed because of the restart
    Set<Long> policyRuleIds = getActualPolicyRuleIds();
    int numLaunched = 0;
    // Submit runnable rules to scheduler
    for (RuleInfoRepo infoRepo : mapRules.values()) {
      RuleInfo rule = infoRepo.getRuleInfoRef();
      if (rule.getState() == RuleState.ACTIVE) {
        RuleExecutor ruleExecutor = infoRepo.launchExecutor(this);
        RuleTranslationResult tr = ruleExecutor.getTranslateResult();
        TimeBasedScheduleInfo si = tr.getScheduleInfo();
        Optional.ofNullable(rule.getLastCheckTime())
            .filter(time -> time != 0)
            .ifPresent(si::setFirstCheckTime);
        boolean sub = submitRuleToScheduler(ruleExecutor, policyRuleIds.contains(rule.getId()));
        numLaunched += sub ? 1 : 0;
      }
    }
    LOG.info("Started. " + numLaunched + " rules launched for execution.");
  }

  private Set<Long> getActualPolicyRuleIds() throws MetaStoreException {
    try {
      return metaStore.replicationPolicyRuleDao().getAll().stream()
          .filter(policyRule -> !policyRule.isObsolete())
          .map(ReplicationPolicyRule::getRuleId)
          .collect(Collectors.toSet());
    } catch (Exception e) {
      throw new MetaStoreException(e);
    }
  }

  /** Stop services. */
  @Override
  public void stop() throws IOException {
    LOG.info("Stopping ...");
    isClosed = true;

    try {
      if (execScheduler != null) {
        execScheduler.shutdown();
      }
    } catch (Exception e) {
      LOG.error("Error stopping execution scheduler", e);
    }

    LOG.info("Stopped.");
  }

  @Override
  public AuditService getAuditService() {
    return auditService;
  }

  @Override
  public SmartPrincipalManager getPrincipalService() {
    return smartPrincipalManager;
  }

  @Override
  public SearchResult<RuleInfo> search(
      RuleSearchRequest searchRequest,
      PageRequest<RuleSortField> pageRequest) throws IOException {
    return ruleInfoHandler.search(searchRequest, pageRequest);
  }

  @Override
  public List<RuleInfo> search(RuleSearchRequest searchRequest) throws IOException {
    return ruleInfoHandler.search(searchRequest);
  }
}
