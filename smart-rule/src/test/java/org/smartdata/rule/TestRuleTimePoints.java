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
package org.smartdata.rule;

import org.antlr.v4.runtime.ANTLRInputStream;
import org.antlr.v4.runtime.CommonTokenStream;
import org.junit.Test;
import org.smartdata.model.rule.TimeBasedScheduleInfo;
import org.smartdata.rule.exceptions.RuleParserException;
import org.smartdata.rule.parser.SmartRuleLexer;
import org.smartdata.rule.parser.SmartRuleParser;
import org.smartdata.rule.parser.SmartRuleVisitTranslator;

import java.io.IOException;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

public class TestRuleTimePoints {

  @Test
  public void testTimePointInServerTimeZone() throws Exception {
    TimeBasedScheduleInfo schedule = translateSchedule("at \"2026-10-21 10:00:00\"");

    assertEquals(serverTime("2026-10-21T10:00:00"), schedule.getStartTime());
  }

  @Test
  public void testTimePointWithOffset() throws Exception {
    TimeBasedScheduleInfo schedule = translateSchedule(
        "every 5s from \"2026-10-21 10:00:00Z\" to \"2026-10-22 10:00:00+03:00\"");

    assertEquals(utcTime("2026-10-21T10:00:00Z"), schedule.getStartTime());
    assertEquals(utcTime("2026-10-22T07:00:00Z"), schedule.getEndTime());
  }

  @Test
  public void testTimePointWithFraction() throws Exception {
    assertEquals(utcTime("2026-10-21T10:00:00.250Z"),
        translateSchedule("at \"2026-10-21 10:00:00.25Z\"").getStartTime());
    assertEquals(serverTime("2026-10-21T10:00:00.123"),
        translateSchedule("at \"2026-10-21 10:00:00.123456\"").getStartTime());
  }

  @Test
  public void testInvalidTimePointWithOffset() throws Exception {
    assertThrows(RuleParserException.class,
        () -> translateSchedule("at \"2026-13-21 10:00:00Z\""));
  }

  private static TimeBasedScheduleInfo translateSchedule(String trigger) throws IOException {
    String rule = "file: " + trigger + " | path matches \"/data/*\" | cache";
    SmartRuleParser parser = new SmartRuleParser(
        new CommonTokenStream(new SmartRuleLexer(new ANTLRInputStream(rule))));
    SmartRuleVisitTranslator translator = new SmartRuleVisitTranslator();
    translator.visit(parser.ssmrule());
    return translator.generateSql().getScheduleInfo();
  }

  private static long serverTime(String dateTime) {
    return LocalDateTime.parse(dateTime).atZone(ZoneId.systemDefault()).toInstant().toEpochMilli();
  }

  private static long utcTime(String dateTime) {
    return Instant.parse(dateTime).toEpochMilli();
  }
}
