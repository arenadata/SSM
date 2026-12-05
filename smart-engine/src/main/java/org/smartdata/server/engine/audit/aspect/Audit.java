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
package org.smartdata.server.engine.audit.aspect;

import org.smartdata.model.audit.UserActivityObject;
import org.smartdata.model.audit.UserActivityOperation;
import org.smartdata.model.audit.UserActivityResult;
import org.smartdata.server.engine.audit.AuditService;
import org.smartdata.server.engine.audit.Auditable;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Results of the execution of the {@link Auditable auditable} class methods,
 * marked with this annotation will be logged in the {@link AuditService} with
 * {@link UserActivityResult} set depending on successful/exceptional method execution.
 * <br>
 * Besides {@link UserActivityOperation} and {@link UserActivityObject}, user should
 * provide id of the audit object by using {@link AuditId @AuditId} or
 * {@link ReturnsAuditId @ReturnsAuditId} annotations.
 */
@Target(ElementType.METHOD)
@Retention(RetentionPolicy.RUNTIME)
public @interface Audit {
  UserActivityOperation operation();

  UserActivityObject objectType();

  /**
   * Whether to execute the method and log its success event in the same transaction,
   * so that the event is logged only along with the committed method changes.
   * The failure event is logged after the transaction is rolled back, so the method
   * shouldn't be called in the outer transaction.
   */
  boolean transactional() default false;
}
