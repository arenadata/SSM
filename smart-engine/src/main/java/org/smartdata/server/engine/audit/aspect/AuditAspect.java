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

import org.aspectj.lang.JoinPoint;
import org.aspectj.lang.ProceedingJoinPoint;
import org.aspectj.lang.annotation.Around;
import org.aspectj.lang.annotation.Aspect;
import org.aspectj.lang.annotation.Pointcut;
import org.smartdata.metastore.MetaStoreException;
import org.smartdata.model.audit.UserActivityEvent;
import org.smartdata.model.audit.UserActivityResult;
import org.smartdata.server.engine.audit.AuditService;
import org.smartdata.server.engine.audit.Auditable;

import java.lang.reflect.UndeclaredThrowableException;
import java.time.Instant;

@Aspect
public class AuditAspect {

  @Pointcut("execution(* org.smartdata.server.engine.audit.Auditable+.* "
      + "(@org.smartdata.server.engine.audit.aspect.AuditId (*), ..)) "
      + "&& args(objectId, ..) "
      + "&& @annotation(audit)")
  public void auditableMethodWithIdArg(Audit audit, long objectId) {
  }

  @Pointcut("execution(@org.smartdata.server.engine.audit.aspect.ReturnsAuditId "
      + "long org.smartdata.server.engine.audit.Auditable+.* ((*), ..)) "
      + "&& @annotation(audit)")
  public void auditableMethodReturningId(Audit audit) {
  }

  @Around(
      value = "auditableMethodWithIdArg(audit, objectId)",
      argNames = "joinPoint,audit,objectId")
  public Object auditMethodWithIdArg(
      ProceedingJoinPoint joinPoint, Audit audit, long objectId) throws Throwable {
    return proceedAudited(joinPoint, audit, objectId);
  }

  @Around(
      value = "auditableMethodReturningId(audit)",
      argNames = "joinPoint,audit")
  public Object auditMethodReturningId(
      ProceedingJoinPoint joinPoint, Audit audit) throws Throwable {
    return proceedAudited(joinPoint, audit, null);
  }

  /**
   * Executes the method and logs its success event, in the same transaction
   * if the method is transactional. If the method fails, logs the failure event
   * after the transaction is rolled back.
   */
  private Object proceedAudited(
      ProceedingJoinPoint joinPoint, Audit audit, Long objectId) throws Exception {
    try {
      return audit.transactional()
          ? proceedAuditedInTransaction(joinPoint, audit, objectId)
          : proceedAuditedDirectly(joinPoint, audit, objectId);
    } catch (Exception exception) {
      try {
        logFailure(joinPoint, audit, objectId, exception);
      } catch (Exception logException) {
        exception.addSuppressed(logException);
      }
      throw exception;
    }
  }

  private Object proceedAuditedInTransaction(
      ProceedingJoinPoint joinPoint, Audit audit, Long objectId) throws Exception {
    try {
      return getAuditService(joinPoint).inTransaction(
          () -> proceedAuditedDirectly(joinPoint, audit, objectId));
    } catch (MetaStoreException exception) {
      throw (Exception) exception.getCause();
    }
  }

  private Object proceedAuditedDirectly(
      ProceedingJoinPoint joinPoint, Audit audit, Long objectId) throws Exception {
    Object result = proceed(joinPoint);
    logSuccess(joinPoint, audit, objectId == null ? (Long) result : objectId);
    return result;
  }

  private void logSuccess(JoinPoint joinPoint, Audit audit, long objectId) {
    UserActivityEvent event = eventBuilder(joinPoint, audit, objectId)
        .result(UserActivityResult.SUCCESS)
        .build();

    logEvent(joinPoint, event);
  }

  private void logFailure(
      JoinPoint joinPoint, Audit audit, Long objectId, Exception exception) {
    UserActivityEvent event = eventBuilder(joinPoint, audit, objectId)
        .result(UserActivityResult.FAILURE)
        .additionalInfo(exception.getMessage())
        .build();

    logEvent(joinPoint, event);
  }

  private void logEvent(JoinPoint joinPoint, UserActivityEvent event) {
    getAuditService(joinPoint).logEvent(event);
  }

  private AuditService getAuditService(JoinPoint joinPoint) {
    Auditable auditable = (Auditable) joinPoint.getThis();
    AuditService auditService = auditable.getAuditService();

    if (auditService == null) {
      throw new IllegalStateException(
          "getAuditService() method should return non-null value");
    }
    return auditService;
  }

  private UserActivityEvent.Builder eventBuilder(
      JoinPoint joinPoint, Audit audit, Long objectId) {
    Auditable auditable = (Auditable) joinPoint.getThis();

    String currentUserName = auditable.getPrincipalService()
        .getCurrentPrincipal()
        .getName();

    return UserActivityEvent.builder()
        .objectId(objectId)
        .operation(audit.operation())
        .objectType(audit.objectType())
        .username(currentUserName)
        .timestamp(Instant.now());
  }

  private static Object proceed(ProceedingJoinPoint joinPoint) throws Exception {
    try {
      return joinPoint.proceed();
    } catch (Exception | Error exception) {
      throw exception;
    } catch (Throwable throwable) {
      throw new UndeclaredThrowableException(throwable);
    }
  }
}
