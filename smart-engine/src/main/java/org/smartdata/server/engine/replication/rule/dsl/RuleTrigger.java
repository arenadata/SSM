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
package org.smartdata.server.engine.replication.rule.dsl;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeFormatterBuilder;
import java.time.temporal.ChronoField;

/**
 * Trigger part of the rule, defining when the rule is checked.
 */
public interface RuleTrigger {
  /**
   * Time points are rendered in UTC with the explicit offset and milliseconds, so they
   * don't depend on the server time zone, see {@code SmartRuleVisitTranslator#pharseConstTimePoint}.
   */
  DateTimeFormatter TIME_POINT_FORMATTER = new DateTimeFormatterBuilder()
      .appendPattern("yyyy-MM-dd HH:mm:ss")
      .appendFraction(ChronoField.MILLI_OF_SECOND, 0, 3, true)
      .appendOffset("+HH:MM", "Z")
      .toFormatter()
      .withZone(ZoneOffset.UTC);

  String render();

  static String renderTimePoint(Instant timePoint) {
    return timePoint == null
        ? "now"
        : "\"" + TIME_POINT_FORMATTER.format(timePoint) + "\"";
  }
}
