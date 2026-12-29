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
package org.smartdata.metastore.dao.postgres;

import org.smartdata.metastore.dao.AbstractDao;
import org.smartdata.metastore.dao.ReplicationPolicyRuleDao;
import org.smartdata.model.replication.ReplicationPolicyRule;
import org.smartdata.model.replication.ReplicationRuleType;

import javax.sql.DataSource;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

public class PostgresReplicationPolicyRuleDao
    extends AbstractDao implements ReplicationPolicyRuleDao {
  private static final String TABLE_NAME = "replication_policy_rule";

  private static final String RULE_ID_FIELD = "rule_id";
  private static final String POLICY_ID_FIELD = "policy_id";
  private static final String TYPE_FIELD = "type";
  private static final String SOURCE_FIELD = "source";
  private static final String OBSOLETE_SINCE_FIELD = "obsolete_since";

  private static final String SELECT_SQL = "SELECT * FROM " + TABLE_NAME;
  private static final String ORDER_CLAUSE = " ORDER BY " + RULE_ID_FIELD;

  public PostgresReplicationPolicyRuleDao(DataSource dataSource) {
    super(dataSource, TABLE_NAME);
  }

  @Override
  public void insert(ReplicationPolicyRule rule) {
    insert(rule, this::toMap);
  }

  @Override
  public Optional<ReplicationPolicyRule> getByRuleId(long ruleId) {
    return jdbcTemplate.query(
            SELECT_SQL + " WHERE " + RULE_ID_FIELD + " = ?", this::mapRow, ruleId)
        .stream()
        .findFirst();
  }

  @Override
  public List<ReplicationPolicyRule> getByPolicyId(long policyId) {
    return jdbcTemplate.query(
        SELECT_SQL + " WHERE " + POLICY_ID_FIELD + " = ?" + ORDER_CLAUSE,
        this::mapRow, policyId);
  }

  @Override
  public List<ReplicationPolicyRule> getAll() {
    return jdbcTemplate.query(SELECT_SQL + ORDER_CLAUSE, this::mapRow);
  }

  @Override
  public Set<Long> getPolicyIds() {
    return new HashSet<>(jdbcTemplate.queryForList(
        "SELECT DISTINCT " + POLICY_ID_FIELD + " FROM " + TABLE_NAME, Long.class));
  }

  @Override
  public void markObsolete(Collection<Long> ruleIds, Instant obsoleteSince) {
    List<Object[]> arguments = ruleIds.stream()
        .map(ruleId -> new Object[]{obsoleteSince.toEpochMilli(), ruleId})
        .collect(Collectors.toList());
    jdbcTemplate.batchUpdate("UPDATE " + TABLE_NAME
        + " SET " + OBSOLETE_SINCE_FIELD + " = ?"
        + " WHERE " + RULE_ID_FIELD + " = ? AND " + OBSOLETE_SINCE_FIELD + " IS NULL", arguments);
  }

  @Override
  public void delete(long ruleId) {
    jdbcTemplate.update(
        "DELETE FROM " + TABLE_NAME + " WHERE " + RULE_ID_FIELD + " = ?", ruleId);
  }

  private ReplicationPolicyRule mapRow(ResultSet resultSet, int rowNum) throws SQLException {
    long obsoleteSince = resultSet.getLong(OBSOLETE_SINCE_FIELD);
    boolean isObsolete = !resultSet.wasNull();

    return ReplicationPolicyRule.builder()
        .ruleId(resultSet.getLong(RULE_ID_FIELD))
        .policyId(resultSet.getLong(POLICY_ID_FIELD))
        .type(ReplicationRuleType.valueOf(resultSet.getString(TYPE_FIELD)))
        .source(resultSet.getString(SOURCE_FIELD))
        .obsoleteSince(isObsolete ? Instant.ofEpochMilli(obsoleteSince) : null)
        .build();
  }

  private Map<String, Object> toMap(ReplicationPolicyRule rule) {
    Map<String, Object> parameters = new HashMap<>();
    parameters.put(RULE_ID_FIELD, rule.getRuleId());
    parameters.put(POLICY_ID_FIELD, rule.getPolicyId());
    parameters.put(TYPE_FIELD, rule.getType().name());
    parameters.put(SOURCE_FIELD, rule.getSource());
    parameters.put(OBSOLETE_SINCE_FIELD, Optional.ofNullable(rule.getObsoleteSince())
        .map(Instant::toEpochMilli)
        .orElse(null));
    return parameters;
  }
}
