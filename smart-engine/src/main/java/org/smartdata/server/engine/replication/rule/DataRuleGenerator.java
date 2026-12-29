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

import org.apache.commons.lang3.Strings;
import org.smartdata.action.SyncAction;
import org.smartdata.hdfs.action.CopyPreservedAttributesSupport;
import org.smartdata.model.FileDiffType;
import org.smartdata.model.PreserveAttribute;
import org.smartdata.model.replication.DataReplicationSettings;
import org.smartdata.model.replication.ReplicationRuleType;
import org.smartdata.server.engine.replication.rule.dsl.RuleAction;
import org.smartdata.server.engine.replication.rule.dsl.RuleObjectType;
import org.smartdata.server.engine.replication.rule.dsl.SsmRule;
import org.smartdata.utils.PathUtil;

import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.smartdata.server.engine.replication.rule.ReplicationRuleSupport.includedEvents;
import static org.smartdata.server.engine.replication.rule.ReplicationRuleSupport.renderEvents;
import static org.smartdata.server.engine.replication.rule.ReplicationRuleSupport.toTrigger;
import static org.smartdata.server.engine.replication.rule.dsl.MatchesCondition.pathMatches;

/**
 * Generates sync rules per root directory of the replication source,
 * merged from the locations of the selected Hive entities: the rule for
 * the root directory contents and the rule for the root directory itself.
 */
public class DataRuleGenerator implements RuleGenerator<DataRuleGenerationRequest> {
  static final Set<PreserveAttribute> DEFAULT_PRESERVED_ATTRIBUTES =
      EnumSet.of(PreserveAttribute.OWNER, PreserveAttribute.GROUP, PreserveAttribute.PERMISSIONS);
  /** Events of the root directory itself, replicated by the separate rule. */
  static final Set<FileDiffType> ROOT_DIRECTORY_EVENTS =
      EnumSet.of(FileDiffType.DELETE, FileDiffType.RENAME, FileDiffType.METADATA);

  @Override
  public RuleGenerationResult generate(DataRuleGenerationRequest request) {
    DataReplicationSettings settings = request.getSettings();
    if (!settings.isEnabled()) {
      return RuleGenerationResult.empty();
    }

    List<GeneratedRule> rules = normalizeRoots(request.getRoots()).stream()
        .flatMap(root -> Stream.concat(
            Stream.of(buildRule(request, root)),
            buildRootDirectoryRule(request, root).stream()))
        .collect(Collectors.toList());
    return new RuleGenerationResult(rules);
  }

  private GeneratedRule buildRule(DataRuleGenerationRequest request, String root) {
    SsmRule rule = SsmRule.builder()
        .objectType(RuleObjectType.FILE)
        .trigger(toTrigger(request.getSchedule()))
        .condition(pathMatches(root + "*"))
        .action(buildAction(request, root, includedEvents(
            request.getSettings().getEvents(), FileDiffType.FILTERABLE_DIFF_TYPES)))
        .build();
    return new GeneratedRule(ReplicationRuleType.DATA, root, rule);
  }

  /**
   * Builds the rule for the root directory itself, e.g. to replicate its recursive deletion,
   * which isn't matched by the rule for its contents. The parent directory is the sync
   * source of the rule, since it's the base directory of the root directory path.
   * Only the root directory events are included, so the parent directory isn't synced.
   */
  private Optional<GeneratedRule> buildRootDirectoryRule(
      DataRuleGenerationRequest request, String root) {
    String rootDirectory = Strings.CS.removeEnd(root, "/");
    Set<FileDiffType> events = rootDirectoryEvents(request.getSettings().getEvents());
    if (rootDirectory.isEmpty() || events.isEmpty()) {
      return Optional.empty();
    }

    SsmRule rule = SsmRule.builder()
        .objectType(RuleObjectType.FILE)
        .trigger(toTrigger(request.getSchedule()))
        .condition(pathMatches(rootDirectory))
        .action(buildAction(request, PathUtil.getBaseDir(rootDirectory),
            Optional.of(renderEvents(events))))
        .build();
    return Optional.of(new GeneratedRule(ReplicationRuleType.DATA, rootDirectory, rule));
  }

  private static Set<FileDiffType> rootDirectoryEvents(Set<FileDiffType> events) {
    Set<FileDiffType> rootDirectoryEvents = EnumSet.copyOf(ROOT_DIRECTORY_EVENTS);
    if (events != null && !events.isEmpty()) {
      rootDirectoryEvents.retainAll(events);
    }
    return rootDirectoryEvents;
  }

  /**
   * Normalizes the roots.
   *
   * @return sorted roots, ending with the path separator
   */
  private static List<String> normalizeRoots(List<String> roots) {
    return roots.stream()
        .map(PathUtil::addPathSeparator)
        .sorted()
        .distinct()
        .collect(Collectors.toList());
  }

  private RuleAction buildAction(
      DataRuleGenerationRequest request, String sourceDirectory, Optional<String> events) {
    String targetHdfsUri = Strings.CI.removeEnd(request.getTargetCluster().getHdfsUri(), "/");
    RuleAction action = RuleAction.action(SyncAction.NAME)
        .arg(SyncAction.DEST, targetHdfsUri + sourceDirectory)
        .arg(SyncAction.PRESERVE, renderPreservedAttributes(request.getSettings()));
    events.ifPresent(includedEvents -> action.arg(SyncAction.INCLUDE, includedEvents));
    return action;
  }

  private static String renderPreservedAttributes(DataReplicationSettings settings) {
    Set<PreserveAttribute> attributes = Optional.ofNullable(settings.getPreservedAttributes())
        .orElse(DEFAULT_PRESERVED_ATTRIBUTES);
    if (attributes.isEmpty()) {
      return CopyPreservedAttributesSupport.PRESERVE_NONE;
    }
    // attributes are always specified explicitly, since the default attributes
    // of the copy and metadata sync actions are different
    return attributes.stream()
        .sorted()
        .map(PreserveAttribute::toString)
        .collect(Collectors.joining(","));
  }
}
