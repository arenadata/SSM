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
package org.smartdata.hdfs.scheduler;

import com.google.common.util.concurrent.RateLimiter;
import org.apache.hadoop.conf.Configuration;
import org.apache.hadoop.fs.FileStatus;
import org.apache.hadoop.fs.FileSystem;
import org.apache.hadoop.fs.Path;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.smartdata.SmartContext;
import org.smartdata.action.SyncAction;
import org.smartdata.conf.SmartConf;
import org.smartdata.conf.SmartConfKeys;
import org.smartdata.exception.ActionRejectedException;
import org.smartdata.hdfs.action.CopyDirectoryAction;
import org.smartdata.hdfs.action.CopyFileAction;
import org.smartdata.hdfs.action.HdfsAction;
import org.smartdata.hdfs.file.equality.FileEqualityStrategy;
import org.smartdata.metastore.MetaStore;
import org.smartdata.metastore.MetaStoreException;
import org.smartdata.model.ActionInfo;
import org.smartdata.model.CmdletInfo;
import org.smartdata.model.CompressionFileState;
import org.smartdata.model.FileDiff;
import org.smartdata.model.FileDiffState;
import org.smartdata.model.FileDiffType;
import org.smartdata.model.FileInfo;
import org.smartdata.model.FileState;
import org.smartdata.model.LaunchAction;
import org.smartdata.model.action.ActionSchedulerService;
import org.smartdata.model.action.ScheduleResult;
import org.smartdata.protocol.message.LaunchCmdlet;

import java.io.IOException;
import java.net.URI;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Queue;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import static org.smartdata.conf.SmartConfKeys.SMART_ACTION_COPY_THROTTLE_MB_DEFAULT;
import static org.smartdata.conf.SmartConfKeys.SMART_ACTION_COPY_THROTTLE_MB_KEY;
import static org.smartdata.conf.SmartConfKeys.SMART_COPY_SCHEDULER_ACTION_RETRY_COUNT_DEFAULT;
import static org.smartdata.conf.SmartConfKeys.SMART_COPY_SCHEDULER_ACTION_RETRY_COUNT_KEY;
import static org.smartdata.conf.SmartConfKeys.SMART_COPY_SCHEDULER_APPEND_CHAIN_MERGE_COUNT_DEFAULT;
import static org.smartdata.conf.SmartConfKeys.SMART_COPY_SCHEDULER_APPEND_CHAIN_MERGE_COUNT_KEY;
import static org.smartdata.conf.SmartConfKeys.SMART_COPY_SCHEDULER_APPEND_CHAIN_MERGE_SIZE_DEFAULT;
import static org.smartdata.conf.SmartConfKeys.SMART_COPY_SCHEDULER_APPEND_CHAIN_MERGE_SIZE_KEY;
import static org.smartdata.conf.SmartConfKeys.SMART_COPY_SCHEDULER_BASE_SYNC_BATCH_DEFAULT;
import static org.smartdata.conf.SmartConfKeys.SMART_COPY_SCHEDULER_BASE_SYNC_BATCH_KEY;
import static org.smartdata.conf.SmartConfKeys.SMART_COPY_SCHEDULER_CHECK_INTERVAL_DEFAULT;
import static org.smartdata.conf.SmartConfKeys.SMART_COPY_SCHEDULER_CHECK_INTERVAL_KEY;
import static org.smartdata.conf.SmartConfKeys.SMART_COPY_SCHEDULER_DIFF_CACHE_SYNC_THRESHOLD_DEFAULT;
import static org.smartdata.conf.SmartConfKeys.SMART_COPY_SCHEDULER_DIFF_CACHE_SYNC_THRESHOLD_KEY;
import static org.smartdata.conf.SmartConfKeys.SMART_COPY_SCHEDULER_FILE_DIFF_ARCHIVE_SIZE_DEFAULT;
import static org.smartdata.conf.SmartConfKeys.SMART_COPY_SCHEDULER_FILE_DIFF_ARCHIVE_SIZE_KEY;
import static org.smartdata.model.FileDiffState.APPLIED;
import static org.smartdata.model.FileDiffState.MERGED;
import static org.smartdata.model.FileDiffState.PENDING;
import static org.smartdata.model.FileDiffState.isTerminalState;
import static org.smartdata.model.FileDiffType.DELETE;
import static org.smartdata.utils.ConfigUtil.toRemoteClusterConfig;
import static org.smartdata.utils.FileDiffUtils.getDest;
import static org.smartdata.utils.FileDiffUtils.getLength;
import static org.smartdata.utils.FileDiffUtils.getOffset;
import static org.smartdata.utils.FileDiffUtils.isBaseOperation;
import static org.smartdata.utils.FileDiffUtils.isCreateFileDiff;
import static org.smartdata.utils.PathUtil.pathStartsWith;

public class CopyScheduler extends ActionSchedulerService {
  private static final Logger LOG = LoggerFactory.getLogger(CopyScheduler.class);

  private static final List<String> SUPPORTED_ACTIONS = Collections.singletonList("sync");

  private final MetaStore metaStore;

  // Fixed rate scheduler
  private final ScheduledExecutorService executorService;
  // Global variables
  private final Configuration conf;
  // <File path, file diff id>
  private final Set<String> fileLocks;
  // <actionId, file diff id>
  private final Map<Long, Long> actionDiffMap;
  // <File path, FileChain object>
  private final Map<String, ScheduleTask.FileChain> fileDiffChains;
  // <diffId, Fail times>
  private final Map<Long, Integer> fileDiffFailedTimes;
  // BaseSync queue
  private final Map<String, String> initialSyncQueue;
  // ids of the base sync diffs, whose files are still in the initial sync queue
  // or whose file diffs aren't merged into the file chains yet
  private final Set<Long> runningInitialSyncs;
  // Check interval of executorService
  private final long checkInterval;
  // Cache of the file_diff
  private final Map<Long, FileDiff> fileDiffCache;
  // cache sync threshold
  private final int cacheSyncTh;
  // record the file_diff whether being changed
  private final Set<Long> changedFileInCacheDiffIds;
  private final RateLimiter rateLimiter;
  // records the number of file diffs in useless states
  private final AtomicInteger numFileDiffUseless = new AtomicInteger(0);
  // record the file diff info in order for check use
  // todo encapsulate actions on archive in separate class
  private final List<FileDiff> fileDiffArchive;
  // contains fileDiffs for deferred termination
  private final Queue<FileDiff> fileDiffsToTerminate;
  private final FileEqualityStrategy fileEqualityStrategy;

  private final int fileDiffArchiveSize;
  private final long appendMergeLenThreshold;
  private final long appendMergeCountThreshold;
  private final int syncActionRetryCount;
  private final int initialSyncBatchSize;

  public CopyScheduler(SmartContext context, MetaStore metaStore) {
    super(context);
    this.metaStore = metaStore;
    this.fileLocks = ConcurrentHashMap.newKeySet();
    this.actionDiffMap = new ConcurrentHashMap<>();
    this.fileDiffChains = new ConcurrentHashMap<>();
    this.fileDiffFailedTimes = new ConcurrentHashMap<>();
    this.initialSyncQueue = new ConcurrentHashMap<>();
    this.runningInitialSyncs = ConcurrentHashMap.newKeySet();
    this.executorService = Executors.newScheduledThreadPool(2);
    this.fileDiffCache = new ConcurrentHashMap<>();
    this.fileDiffsToTerminate = new ConcurrentLinkedQueue<>();
    this.changedFileInCacheDiffIds = ConcurrentHashMap.newKeySet();
    this.conf = Optional.ofNullable(getContext())
        .map(SmartContext::getConf)
        .orElseGet(SmartConf::new);

    // Conf related parameters
    this.cacheSyncTh = conf.getInt(
        SMART_COPY_SCHEDULER_DIFF_CACHE_SYNC_THRESHOLD_KEY,
        SMART_COPY_SCHEDULER_DIFF_CACHE_SYNC_THRESHOLD_DEFAULT);
    this.checkInterval = conf.getLong(
        SMART_COPY_SCHEDULER_CHECK_INTERVAL_KEY,
        SMART_COPY_SCHEDULER_CHECK_INTERVAL_DEFAULT);
    this.fileDiffArchiveSize = conf.getInt(
        SMART_COPY_SCHEDULER_FILE_DIFF_ARCHIVE_SIZE_KEY,
        SMART_COPY_SCHEDULER_FILE_DIFF_ARCHIVE_SIZE_DEFAULT);
    this.appendMergeLenThreshold = conf.getLong(
        SMART_COPY_SCHEDULER_APPEND_CHAIN_MERGE_SIZE_KEY,
        SMART_COPY_SCHEDULER_APPEND_CHAIN_MERGE_SIZE_DEFAULT);
    this.appendMergeCountThreshold = conf.getLong(
        SMART_COPY_SCHEDULER_APPEND_CHAIN_MERGE_COUNT_KEY,
        SMART_COPY_SCHEDULER_APPEND_CHAIN_MERGE_COUNT_DEFAULT);
    this.syncActionRetryCount = conf.getInt(
        SMART_COPY_SCHEDULER_ACTION_RETRY_COUNT_KEY,
        SMART_COPY_SCHEDULER_ACTION_RETRY_COUNT_DEFAULT);
    this.initialSyncBatchSize = conf.getInt(
        SMART_COPY_SCHEDULER_BASE_SYNC_BATCH_KEY,
        SMART_COPY_SCHEDULER_BASE_SYNC_BATCH_DEFAULT);
    // throttle for copy action
    long throttleInMb = conf.getLong(
        SMART_ACTION_COPY_THROTTLE_MB_KEY,
        SMART_ACTION_COPY_THROTTLE_MB_DEFAULT);
    this.rateLimiter = throttleInMb > 0
        ? RateLimiter.create(throttleInMb) : null;
    try {
      this.numFileDiffUseless.addAndGet(metaStore.getUselessFileDiffNum());
    } catch (MetaStoreException e) {
      LOG.error("Failed to get num of useless file diffs!", e);
    }
    this.fileDiffArchive = new CopyOnWriteArrayList<>();
    this.fileEqualityStrategy = FileEqualityStrategy.from(conf);
  }

  @Override
  public ScheduleResult onSchedule(CmdletInfo cmdletInfo, ActionInfo actionInfo,
      LaunchCmdlet cmdlet, LaunchAction action) {
    if (!actionInfo.getActionName().equals("sync")) {
      return ScheduleResult.FAIL;
    }
    String srcDir = action.getArgs().get(SyncAction.SRC);
    String path = action.getArgs().get(HdfsAction.FILE_PATH);
    String destDir = action.getArgs().get(SyncAction.DEST);
    String destPath = path.replaceFirst(srcDir, destDir);
    // Check again to avoid corner cases
    long diffId = Optional.ofNullable(fileDiffChains.get(path))
        .map(ScheduleTask.FileChain::getHead)
        .orElse(-1L);
    if (diffId == -1) {
      // FileChain is already empty
      LOG.warn("File chain not found for path {}", path);
      fileLocks.remove(path);
      return ScheduleResult.FAIL;
    }
    FileDiff fileDiff = fileDiffCache.get(diffId);
    if (fileDiff == null) {
      LOG.warn("File diff cache entry not found for path {}", path);
      fileLocks.remove(path);
      return ScheduleResult.FAIL;
    }
    if (fileDiff.getState() != FileDiffState.PENDING) {
      // If file diff is applied or failed
      doOnFileChain(path, chain -> chain.removeFromChain(diffId));
      fileLocks.remove(path);
      LOG.warn("File diff is not PENDING for path {}", path);
      return ScheduleResult.FAIL;
    }
    // wait dependent file diff
    if (requireWait(fileDiff)) {
      LOG.debug("File {} is locked by another action, it will be processed later", path);
      return ScheduleResult.RETRY;
    }

    // Check whether src is compressed, if so, the original length of syncing file should be used.
    // Otherwise, only partial compressed file is copied. Using HDFS copy cmd or SSM copy action
    // will not have such issue, since file length is obtained from SmartDFSClient in that case,
    // where original length is acquired. For copying or syncing a compressed file, the backup
    // file will not be compressed.
    try {
      FileState fileState = metaStore.getFileState(fileDiff.getSrc());
      if (fileState instanceof CompressionFileState && getLength(fileDiff) != null) {
        long length = ((CompressionFileState) fileState).getOriginalLength();
        fileDiff.getParameters().put("-length", Long.toString(length));
      }
    } catch (MetaStoreException e) {
      LOG.error("Failed to get FileState, the syncing file's length may be " +
          "incorrect if it is compressed", e);
    }

    switch (fileDiff.getDiffType()) {
      case APPEND:
        action.setActionType("copy");
        action.getArgs().put(CopyFileAction.DEST_PATH, destPath);
        if (rateLimiter != null) {
          String strLen = getLength(fileDiff);
          if (strLen != null) {
            int appendLen = (int) (Long.parseLong(strLen) >> 20);
            if (appendLen > 0) {
              if (!rateLimiter.tryAcquire(appendLen)) {
                LOG.debug("Cancel Scheduling COPY action {} due to throttling.", actionInfo);
                return ScheduleResult.RETRY;
              }
            }
          }
        }
        break;
      case MKDIR:
        action.setActionType("dircopy");
        action.getArgs().put(CopyDirectoryAction.DEST_PATH, destPath);
        break;
      case DELETE:
        action.setActionType("delete");
        action.getArgs().put(HdfsAction.FILE_PATH, destPath);
        break;
      case RENAME:
        action.setActionType("rename");
        action.getArgs().put(HdfsAction.FILE_PATH, destPath);
        action.getArgs().put("-dest", toTargetPath(getDest(fileDiff), srcDir, destDir));
        fileDiff.getParameters().remove("-dest");
        break;
      case METADATA:
        action.setActionType("metadata");
        action.getArgs().put(HdfsAction.FILE_PATH, destPath);
        break;
      default:
        break;
    }
    // Put all parameters into args
    action.getArgs().putAll(fileDiff.getParameters());
    actionDiffMap.put(actionInfo.getActionId(), diffId);
    if (!fileDiffFailedTimes.containsKey(diffId)) {
      fileDiffFailedTimes.put(diffId, 1);
    }
    return ScheduleResult.SUCCESS;
  }

  @Override
  public List<String> getSupportedActions() {
    return SUPPORTED_ACTIONS;
  }

  /**
   * Maps the source path to the target cluster. The path outside the source directory,
   * e.g. the destination of the rename between the directories of different sync rules,
   * is mapped by the sync rule covering it, which replicates to the same target cluster.
   * If there is no such rule, the path isn't mapped and the action using it fails.
   */
  String toTargetPath(String path, String srcDir, String destDir) {
    if (path.startsWith(srcDir)) {
      return path.replaceFirst(srcDir, destDir);
    }
    URI targetCluster = new Path(destDir).toUri();
    try {
      return metaStore.listAllBackUpInfo().stream()
          .filter(info -> Pattern.matches(info.getSrcPattern(), path))
          .filter(info -> isSameCluster(targetCluster, new Path(info.getDest()).toUri()))
          .findFirst()
          .map(info -> path.replaceFirst(info.getSrc(), info.getDest()))
          .orElse(path);
    } catch (MetaStoreException e) {
      LOG.error("Error mapping path {} to the target cluster", path, e);
      return path;
    }
  }

  private static boolean isSameCluster(URI lhs, URI rhs) {
    return Objects.equals(lhs.getScheme(), rhs.getScheme())
        && Objects.equals(lhs.getAuthority(), rhs.getAuthority());
  }

  private boolean isFileLocked(String path) {
    if (fileLocks.contains(path)) {
      LOG.debug("File {} is locked: it's in fileLocks", path);
      return true;
    }

    if (initialSyncQueue.containsKey(path)) {
      LOG.debug("File {} is locked: it's in initial sync queue", path);
      return true;
    }

    if (!fileDiffChains.containsKey(path)) {
      LOG.debug("File {} is locked: no file diff chain found for this path", path);
      return true;
    }

    if (fileDiffChains.get(path).isEmpty()) {
      LOG.debug("File {} is locked: file diff chain for this path is empty", path);
      return true;
    }

    return false;
  }

  private boolean requireWait(FileDiff fileDiff) {
    for (FileDiff archiveDiff : fileDiffArchive) {
      if (fileDiff.getDiffId() == archiveDiff.getDiffId()) {
        break;
      }
      if (!isTerminalState(archiveDiff.getState())) {
        if (pathStartsWith(fileDiff.getSrc(), archiveDiff.getSrc())
            || pathStartsWith(archiveDiff.getSrc(), fileDiff.getSrc())) {
          return true;
        }
      }
    }
    return false;
  }

  @Override
  public boolean onSubmit(CmdletInfo cmdletInfo, ActionInfo actionInfo)
      throws IOException {
    // check args
    if (actionInfo.getArgs() == null) {
      throw new ActionRejectedException("No arguments for the action");
    }
    String path = actionInfo.getArgs().get(HdfsAction.FILE_PATH);
    LOG.debug("Submit file {} with lock {}", path, fileLocks);
    // If locked then false
    if (!isFileLocked(path)) {
      // Lock this file/chain to avoid conflict
      fileLocks.add(path);
      return true;
    }
    throw new ActionRejectedException(
        "The submit file " + path + " is in use by another program or user");
  }

  @Override
  public void onActionFinished(CmdletInfo cmdletInfo, ActionInfo actionInfo) {
    // Remove lock
    FileDiff fileDiff;
    if (actionInfo.isFinished()) {
      try {
        long did = actionDiffMap.get(actionInfo.getActionId());
        // Remove for action diff map
        actionDiffMap.remove(actionInfo.getActionId());

        if (fileDiffCache.containsKey(did)) {
          fileDiff = fileDiffCache.get(did);
        } else {
          LOG.error("Duplicate sync action->[ {} ] is triggered", did);
          return;
        }
        if (fileDiff == null) {
          return;
        }
        if (actionInfo.isSuccessful()) {
          fileDiffTerminated(fileDiff);
          //update state in cache
          updateFileDiffInCache(did, FileDiffState.APPLIED);
        } else {
          if (fileDiffFailedTimes.containsKey(did)) {
            int curr = fileDiffFailedTimes.get(did);
            if (curr >= syncActionRetryCount) {
              fileDiffTerminated(fileDiff);
              //update state in cache
              updateFileDiffInCache(did, FileDiffState.FAILED);
            } else {
              fileDiffFailedTimes.put(did, curr + 1);
              // Unlock this file for retry
              fileLocks.remove(fileDiff.getSrc());
            }
          } else {
            fileDiffTerminated(fileDiff);
            updateFileDiffInCache(did, FileDiffState.FAILED);
          }
        }
      } catch (MetaStoreException e) {
        LOG.error("Mark sync action in metastore failed!", e);
      } catch (Exception e) {
        LOG.error("Sync action error", e);
      }
    }
  }

  /**
   * Unlocks the file, its diff stays pending and can be submitted again.
   */
  @Override
  public void onActionCancelled(CmdletInfo cmdletInfo, ActionInfo actionInfo) {
    String path = actionInfo.getArgs().get(HdfsAction.FILE_PATH);
    LOG.debug("Sync action {} of file {} is cancelled", actionInfo.getActionId(), path);
    actionDiffMap.remove(actionInfo.getActionId());
    fileLocks.remove(path);
  }

  /**
   * The interrupted action isn't counted as a failed attempt to apply the diff.
   */
  @Override
  public void onActionInterrupted(CmdletInfo cmdletInfo, ActionInfo actionInfo) {
    onActionCancelled(cmdletInfo, actionInfo);
  }

  private void fileDiffTerminated(FileDiff fileDiff) {
    // Remove the fileDiff from the chain. The diff is not necessarily the chain
    // head anymore, e.g. it could be pulled out of the chain by a delete merge
    // while its action was still running, so remove it by id
    doOnFileChain(fileDiff.getSrc(),
        chain -> chain.removeFromChain(fileDiff.getDiffId()));

    // remove from fileDiffMap which is for retry use
    fileDiffFailedTimes.remove(fileDiff.getDiffId());
  }

  private void doOnFileChain(String filePath, Consumer<ScheduleTask.FileChain> chainAction) {
    fileDiffChains.computeIfPresent(filePath, (ignore, fileChain) -> {
      chainAction.accept(fileChain);
      // delete fileChain in case it's empty
      return fileChain.isEmpty() ? null : fileChain;
    });
  }

  private void runBatchInitialSync() throws MetaStoreException {
    if (initialSyncQueue.isEmpty()) {
      return;
    }
    LOG.debug("Base Sync size = {}", initialSyncQueue.size());

    List<FileDiff> batchFileDiffs = new ArrayList<>();
    List<String> handledFilePaths = new ArrayList<>();
    int index = 0;

    for (Map.Entry<String, String> syncQueueEntry : initialSyncQueue.entrySet()) {
      if (index++ >= initialSyncBatchSize) {
        break;
      }
      FileDiff fileDiff = runFileInitialSync(syncQueueEntry.getKey(), syncQueueEntry.getValue());
      if (fileDiff != null) {
        batchFileDiffs.add(fileDiff);
      }
      handledFilePaths.add(syncQueueEntry.getKey());
    }

    // Batch Insert
    List<Long> diffIds = metaStore.insertFileDiffs(batchFileDiffs);
    for (int i = 0; i < diffIds.size(); i++) {
      batchFileDiffs.get(i).setDiffId(diffIds.get(i));
    }
    fileDiffArchive.addAll(batchFileDiffs);

    // Remove from initialSyncQueue
    for (String src : handledFilePaths) {
      initialSyncQueue.remove(src);
    }
  }

  private List<FileStatus> listFileStatusesOfDirs(String dirName) {
    List<FileStatus> fileStatuses = new ArrayList<>();
    try {
      // We simply use local HDFS conf for getting remote file system.
      // The smart file system configured for local HDFS should not be
      // introduced to remote file system.
      Configuration remoteConf = toRemoteClusterConfig(conf);
      FileSystem fs = FileSystem.get(URI.create(dirName), remoteConf);

      FileStatus[] directoryFileStatuses = fs.listStatus(new Path(dirName));
      for (FileStatus fileStatus : directoryFileStatuses) {
        // add directory
        fileStatuses.add(fileStatus);

        if (!fileStatus.isDirectory()) {
          continue;
        }

        //all the file in this fileStatuses
        // todo replace recursion with queue
        List<FileStatus> childFileStatuses = listFileStatusesOfDirs(fileStatus.getPath().getName());
        if (!childFileStatuses.isEmpty()) {
          fileStatuses.addAll(childFileStatuses);
        }
      }
    } catch (IOException e) {
      LOG.debug("Fetch remote file list error!", e);
    }
    return fileStatuses;
  }

  private void initialSync(long baseSyncId, String srcDir, String destDir)
      throws MetaStoreException {
    runningInitialSyncs.add(baseSyncId);
    List<FileInfo> srcFiles = metaStore.getFilesByPrefix(srcDir);
    LOG.info("Directory initial sync {} files", srcFiles.size());

    // <file name, fileInfo>
    Map<String, FileInfo> filesToSync = new HashMap<>();
    for (FileInfo fileInfo : srcFiles) {
      // Remove prefix/parent
      filesToSync.put(fileInfo.getPath().replaceFirst(srcDir, ""), fileInfo);
    }

    // recursively file lists
    List<FileStatus> fileStatuses = listFileStatusesOfDirs(destDir);
    if (fileStatuses.isEmpty()) {
      LOG.debug("Remote directory is empty!");
    } else {
      LOG.debug("Remote directory contains {} files!", fileStatuses.size());
      for (FileStatus fileStatus : fileStatuses) {
        // only get file name
        // todo it can be buggy because of .getPath().getName()
        String destName = fileStatus.getPath().getName();
        if (filesToSync.containsKey(destName)) {
          FileInfo fileInfo = filesToSync.get(destName);
          String src = fileInfo.getPath();
          String dest = src.replaceFirst(srcDir, destDir);
          initialSyncQueue.put(src, dest);
          filesToSync.remove(destName);
        }
      }
    }

    LOG.debug("Directory Base Sync {} files", filesToSync.size());
    for (FileInfo fileInfo : filesToSync.values()) {
      String src = fileInfo.getPath();
      String dest = src.replaceFirst(srcDir, destDir);
      initialSyncQueue.put(src, dest);
    }
    runBatchInitialSync();
  }

  /**
   * Marks the base sync diffs as applied, once the diffs of all the initially synced files
   * are merged into the file chains, so their actions can be scheduled.
   */
  private void applyInitialSyncs() throws MetaStoreException {
    if (runningInitialSyncs.isEmpty()) {
      return;
    }
    List<Long> baseSyncIds = new ArrayList<>(runningInitialSyncs);
    metaStore.batchUpdateFileDiff(baseSyncIds, APPLIED);
    baseSyncIds.forEach(id -> updateFileDiffArchive(id, APPLIED));
    runningInitialSyncs.removeAll(baseSyncIds);
  }

  private void mergePendingDiffs(String src) throws MetaStoreException {
    // Lock file to avoid diff apply
    fileLocks.add(src);
    try {
      // Mark all related diff in cache as Merged
      if (fileDiffChains.containsKey(src)) {
        fileDiffChains.get(src).mergeAllDiffs();
        fileDiffChains.remove(src);
        pushCacheToDB();
      }
      // Mark all related diff in metastore as Merged
      List<Long> pendingDiffIds = metaStore.getFileDiffsByFileName(src)
          .stream()
          .filter(fileDiff -> fileDiff.getState() == FileDiffState.PENDING)
          .map(FileDiff::getDiffId)
          .collect(Collectors.toList());

      metaStore.batchUpdateFileDiff(pendingDiffIds, FileDiffState.MERGED);
      pendingDiffIds.forEach(id -> updateFileDiffArchive(id, FileDiffState.MERGED));
    } finally {
      // Unlock this file
      fileLocks.remove(src);
    }
  }

  private FileDiff runFileInitialSync(String src, String dest) throws MetaStoreException {
    FileInfo srcFileInfo = metaStore.getFile(src);
    if (srcFileInfo == null || fileLocks.contains(src)) {
      // Primary file doesn't exist or file is syncing
      return null;
    }

    mergePendingDiffs(src);

    if (srcFileInfo.isDir()) {
      FileDiff fileDiff = new FileDiff(FileDiffType.MKDIR, FileDiffState.PENDING);
      fileDiff.setSrc(src);
      return fileDiff;
    }

    FileStatus remoteFileStatus = getFileStatus(dest);
    long copyStartOffset = Optional.ofNullable(remoteFileStatus)
        .map(FileStatus::getLen)
        .filter(remoteFileLength -> remoteFileLength < srcFileInfo.getLength())
        // Copy the full contents of the src file in case of dirty dest file
        // or dest file with the same size but different content
        // or dest file doesn't exist
        .orElse(0L);

    return createAppendFileDiff(srcFileInfo, remoteFileStatus, copyStartOffset);
  }

  private FileDiff createAppendFileDiff(
      FileInfo srcFileInfo, FileStatus remoteFileStatus, long copyStartOffset) {

    FileDiff fileDiff = new FileDiff(FileDiffType.APPEND, FileDiffState.PENDING);
    fileDiff.setSrc(srcFileInfo.getPath());

    fileDiff.setParameter(CopyFileAction.LENGTH,
        String.valueOf(srcFileInfo.getLength() - copyStartOffset));

    fileDiff.setParameter(CopyFileAction.OFFSET_INDEX,
        String.valueOf(copyStartOffset));

    boolean areEqualFiles =
        fileEqualityStrategy.areEqual(srcFileInfo, remoteFileStatus);
    fileDiff.setParameter(CopyFileAction.COPY_CONTENT,
        String.valueOf(!areEqualFiles));

    fileDiff.setRuleId(-1);
    return fileDiff;
  }

  private FileStatus getFileStatus(String path) {
    try {
      FileSystem fs = FileSystem.get(URI.create(path), conf);
      return fs.getFileStatus(new Path(path));
    } catch (IOException e) {
      return null;
    }
  }

  /***
   * add fileDiff to Cache, if diff is already in cache, then print error log
   */
  private void addDiffToCache(FileDiff fileDiff) {
    LOG.debug("Adding {} to file diff cache", fileDiff);
    if (fileDiffCache.containsKey(fileDiff.getDiffId())) {
      LOG.error("File diff {} is already in cache!", fileDiff);
      return;
    }
    fileDiffCache.put(fileDiff.getDiffId(), fileDiff);
  }

  private synchronized void updateFileDiffInCache(
      Long diffId, FileDiffState fileDiffState) throws MetaStoreException {
    LOG.debug("Update file diff wit id {}: new state {}", diffId, fileDiffState);
    if (!fileDiffCache.containsKey(diffId)) {
      return;
    }
    FileDiff fileDiff = fileDiffCache.get(diffId);
    fileDiff.setState(fileDiffState);
    // Update
    changedFileInCacheDiffIds.add(diffId);
    updateFileDiffArchive(diffId, fileDiffState);
    if (changedFileInCacheDiffIds.size() >= cacheSyncTh) {
      // update
      pushCacheToDB();
    }
    if (FileDiffState.isUselessFileDiff(fileDiffState)) {
      numFileDiffUseless.incrementAndGet();
    }
  }

  private synchronized void updateFileDiffArchive(long diffId, FileDiffState state) {
    for (FileDiff diff : fileDiffArchive) {
      if (diff.getDiffId() == diffId) {
        diff.setState(state);
      }
    }
  }

  /***
   * delete cache and remove file lock if necessary
   */
  private void deleteDiffInCache(Long diffId) {
    LOG.debug("Remove file diff wit id {} from cache", diffId);
    if (fileDiffCache.containsKey(diffId)) {
      FileDiff fileDiff = fileDiffCache.get(diffId);
      fileDiffCache.remove(diffId);
      changedFileInCacheDiffIds.remove(diffId);
      // Remove file lock
      fileLocks.remove(fileDiff.getSrc());
    }
  }

  private synchronized void pushCacheToDB() throws MetaStoreException {
    List<FileDiff> updatedFileDiffs = new ArrayList<>();

    // Only check changed cache rather than full cache
    List<Long> terminalFileDiffsToDelete = changedFileInCacheDiffIds.stream()
        .map(fileDiffCache::get)
        .filter(Objects::nonNull)
        .peek(updatedFileDiffs::add)
        .filter(diff -> isTerminalState(diff.getState()))
        .map(FileDiff::getDiffId)
        .collect(Collectors.toList());

    // Push cache to metastore
    if (!updatedFileDiffs.isEmpty()) {
      LOG.debug("Inserting file diff cache to metastore");
      metaStore.updateFileDiff(updatedFileDiffs);
    }
    // Remove file diffs in cache and file lock
    terminalFileDiffsToDelete.forEach(this::deleteDiffInCache);
  }

  @Override
  public void init() throws IOException {
  }

  @Override
  public void start() throws IOException {
    executorService.scheduleAtFixedRate(
        new CopyScheduler.ScheduleTask(), 0, checkInterval,
        TimeUnit.MILLISECONDS);
    // The PurgeFileDiffTask runs in the period of 1800s
    executorService.scheduleAtFixedRate(
        new PurgeFileDiffTask(conf), 0, 1800, TimeUnit.SECONDS);
  }

  @Override
  public void stop() throws IOException {
    try {
      runBatchInitialSync();
    } catch (MetaStoreException e) {
      throw new IOException(e);
    } finally {
      executorService.shutdown();
    }
  }

  private class ScheduleTask implements Runnable {

    private void syncFileDiff() {
      try {
        pushCacheToDB();
        List<FileDiff> pendingDiffs = metaStore.getPendingDiff();
        if (processPendingDiffs(pendingDiffs) && initialSyncQueue.isEmpty()) {
          applyInitialSyncs();
        }
        removeDiffsToTerminate();
      } catch (Exception e) {
        LOG.error("Sync fileDiffs error", e);
      }
    }

    /**
     * Merges the pending diffs into the file chains.
     *
     * @return false if the merge is interrupted by the base sync diff
     */
    private boolean processPendingDiffs(
        List<FileDiff> fileDiffs) throws MetaStoreException {
      for (FileDiff fileDiff : fileDiffs) {
        addToFileDiffArchive(fileDiff);
      }

      LOG.debug("Start processing pending diffs of size {}", fileDiffs.size());
      if (fileDiffs.isEmpty() && initialSyncQueue.isEmpty()) {
        LOG.debug("All Backup directories are synced");
        return true;
      }

      // Merge all existing fileDiffs into fileChains
      for (FileDiff fileDiff : fileDiffs) {
        if (fileDiff.getDiffType() == FileDiffType.BASESYNC) {
          metaStore.updateFileDiff(fileDiff.getDiffId(), FileDiffState.MERGED);
          updateFileDiffArchive(fileDiff.getDiffId(), FileDiffState.MERGED);
          initialSync(fileDiff.getDiffId(), fileDiff.getSrc(), getDest(fileDiff));
          return false;
        }

        if (fileDiffCache.containsKey(fileDiff.getDiffId())) {
          // Skip diff in cache
          continue;
        }
        if (initialSyncQueue.containsKey(fileDiff.getSrc())) {
          // Will be directly sync
          continue;
        }

        // Get or create fileChain
        addFileDiffToChain(fileDiff);
      }
      return true;
    }

    private void removeDiffsToTerminate() {
      while (!fileDiffsToTerminate.isEmpty()) {
        FileDiff diff = fileDiffsToTerminate.poll();
        fileDiffTerminated(diff);
      }
    }

    private void addFileDiffToChain(FileDiff fileDiff) {
      fileDiffChains.compute(fileDiff.getSrc(), (filePath, maybeFileChain) -> {
        try {
          FileChain chain = Optional.ofNullable(maybeFileChain)
              .orElseGet(() -> new FileChain(filePath));
          chain.addToChain(fileDiff);
          return chain;
        } catch (MetaStoreException e) {
          throw new RuntimeException(e);
        }
      });
    }

    private void addToFileDiffArchive(FileDiff newFileDiff) {
      for (FileDiff fileDiff : fileDiffArchive) {
        if (fileDiff.getDiffId() == newFileDiff.getDiffId()) {
          return;
        }
      }
      fileDiffArchive.add(newFileDiff);
      int index = 0;
      while (fileDiffArchive.size() > fileDiffArchiveSize && index < fileDiffArchiveSize) {
        if (isTerminalState(fileDiffArchive.get(index).getState())) {
          fileDiffArchive.remove(index);
          continue;
        }
        index++;
      }
    }

    @Override
    public void run() {
      try {
        runBatchInitialSync();
        syncFileDiff();
        // addToRunning();
      } catch (Exception e) {
        LOG.error("CopyScheduler Run Error", e);
      }
    }

    private class FileChain {
      // Current append length in chain
      private long currAppendLength;
      // Current file path/name
      private final String filePath;
      // file diff id
      private final Queue<Long> diffChain;
      // append file diff id
      private final Queue<Long> appendChain;

      FileChain(String filePath) {
        this.diffChain = new ArrayDeque<>();
        this.appendChain = new ArrayDeque<>();
        this.currAppendLength = 0;
        this.filePath = filePath;
      }

      boolean isEmpty() {
        return diffChain.isEmpty();
      }

      void addToChain(FileDiff fileDiff) throws MetaStoreException {
        addDiffToCache(fileDiff);

        long diffId = fileDiff.getDiffId();

        switch (fileDiff.getDiffType()) {
          case APPEND:
            // check if it's actually a create event and we have previous
            // events connected with this path
            if (isCreateFileDiff(fileDiff) && !diffChain.isEmpty()) {
              // mark previous events connected with this path as merged
              mergeAllDiffs();
            }

            if (currAppendLength >= appendMergeLenThreshold ||
                appendChain.size() >= appendMergeCountThreshold) {
              mergeAppend();
            }

            // Add Append to Append Chain
            appendChain.add(diffId);
            // Increase Append length
            currAppendLength += Long.parseLong(getLength(fileDiff));
            diffChain.add(diffId);
            break;
          case RENAME:
            mergeRename(fileDiff);
            break;
          case DELETE:
            mergeDelete(fileDiff);
            break;
          default:
            // Metadata or mkdir
            diffChain.add(diffId);
        }
      }

      void mergeRename(FileDiff renameDiff) throws MetaStoreException {
        boolean isAlreadyLocked = !fileLocks.add(filePath);
        if (isAlreadyLocked) {
          fileDiffCache.remove(renameDiff.getDiffId());
          return;
        }

        try {
          LOG.debug("Rename chain merge triggered for path {}", filePath);
          boolean hasCreateDiff = false;

          while (!diffChain.isEmpty()) {
            long diffId = removeHead();

            FileDiff diff = fileDiffCache.get(diffId);
            if (diff == null
                // we don't want to delete renamed file in case
                // if there are appends after delete diff
                || diff.getDiffType() == DELETE
                || diff.getState() == APPLIED
                || diff.getState() == MERGED) {
              continue;
            }

            fileDiffsToTerminate.add(diff);
            updateFileDiffInCache(diffId, FileDiffState.FAILED);

            FileDiff newDiff = diff.toBuilder()
                .src(getDest(renameDiff))
                .state(PENDING)
                .createTime(System.currentTimeMillis())
                .build();

            long newDiffId = metaStore.insertFileDiff(newDiff);
            newDiff.setDiffId(newDiffId);

            hasCreateDiff |= isCreateFileDiff(diff);
          }

          // if chain had create file diff, then the file is not yet present,
          // so we can't add rename event. Simple create diff path replacement is sufficient
          if (!hasCreateDiff && isBaseOperation(renameDiff)) {
            diffChain.add(renameDiff.getDiffId());
          } else {
            // mark rename event as applied, because we've already
            // changed create (append) event path
            updateFileDiffInCache(renameDiff.getDiffId(), FileDiffState.APPLIED);
          }
        } finally {
          fileLocks.remove(filePath);
        }
      }

      void mergeAppend() throws MetaStoreException {
        boolean isAlreadyLocked = !fileLocks.add(filePath);
        if (isAlreadyLocked) {
          return;
        }

        try {
          LOG.debug("Append chain merge triggered for path {}", filePath);

          long offset = Integer.MAX_VALUE;
          long totalLength = 0;
          long lastAppend = -1;
          for (long diffId : appendChain) {
            FileDiff fileDiff = fileDiffCache.get(diffId);

            if (fileDiff == null || fileDiff.getState() == FileDiffState.APPLIED) {
              continue;
            }

            long currOffset = getOffset(fileDiff);

            offset = Math.min(offset, currOffset);

            if (currOffset != offset && currOffset != totalLength + offset) {
              // Check offset and length to avoid dirty append
              break;
            }
            updateFileDiffInCache(diffId, FileDiffState.APPLIED);
            // Add current file length to length
            totalLength += Long.parseLong(getLength(fileDiff));
            lastAppend = diffId;
          }
          if (lastAppend == -1) {
            return;
          }
          FileDiff fileDiff = fileDiffCache.get(lastAppend);
          fileDiff.getParameters().put("-offset", "" + offset);
          fileDiff.getParameters().put("-length", "" + totalLength);
          fileDiff.setState(FileDiffState.PENDING);
          // Update fileDiff in metastore
          changedFileInCacheDiffIds.add(fileDiff.getDiffId());
        } finally {
          // Unlock file
          fileLocks.remove(filePath);
        }
        currAppendLength = 0;
        appendChain.clear();
      }

      void mergeDelete(FileDiff fileDiff) throws MetaStoreException {
        LOG.debug("Delete chain merge triggered for path {}", filePath);

        List<FileDiff> coveredDiffs = new ArrayList<>();
        for (FileDiff archiveDiff : fileDiffArchive) {
          if (archiveDiff.getDiffId() == fileDiff.getDiffId()) {
            break;
          }
          if (isTerminalState(archiveDiff.getState())) {
            continue;
          }

          if (pathStartsWith(archiveDiff.getSrc(), fileDiff.getSrc())) {
            if (fileLocks.contains(archiveDiff.getSrc())) {
              // an action for the covered diff is in flight, so defer the whole
              // merge, otherwise we'd mark a running copy as APPLIED. The diff is
              // removed from the cache to be re-processed on the next iteration
              LOG.debug("Delete chain merge for path {} is deferred, "
                  + "file diff {} is in use", filePath, archiveDiff.getDiffId());
              fileDiffCache.remove(fileDiff.getDiffId());
              return;
            }
            coveredDiffs.add(archiveDiff);
          }
        }

        for (FileDiff coveredDiff : coveredDiffs) {
          fileDiffsToTerminate.add(coveredDiff);
          updateFileDiffInCache(coveredDiff.getDiffId(), FileDiffState.APPLIED);
        }
        diffChain.add(fileDiff.getDiffId());
      }

      long getHead() {
        return Optional.ofNullable(diffChain.peek())
            .orElse(-1L);
      }

      long removeHead() {
        if (diffChain.isEmpty()) {
          return -1;
        }
        long diffId = diffChain.poll();
        if (!appendChain.isEmpty() && diffId == appendChain.peek()) {
          appendChain.poll();
        }
        return diffId;
      }

      void removeFromChain(long diffId) {
        diffChain.removeIf(aLong -> aLong == diffId);
        appendChain.removeIf(aLong -> aLong == diffId);
      }

      void mergeAllDiffs() throws MetaStoreException {
        List<Long> diffIds = new ArrayList<>();
        for (long diffId : diffChain) {
          if (fileDiffCache.containsKey(diffId)) {
            updateFileDiffInCache(diffId, FileDiffState.MERGED);
          } else {
            diffIds.add(diffId);
            LOG.error("FileDiff {} is in chain but not in cache", diffId);
          }
        }
        if (!diffIds.isEmpty()) {
          metaStore.batchUpdateFileDiff(diffIds, FileDiffState.MERGED);
        }
        diffChain.clear();
        currAppendLength = 0;
        appendChain.clear();
      }
    }
  }

  private class PurgeFileDiffTask implements Runnable {
    public int maxNumRecords;

    public PurgeFileDiffTask(Configuration conf) {
      this.maxNumRecords = conf.getInt(
          SmartConfKeys.SMART_FILE_DIFF_MAX_NUM_RECORDS_KEY,
          SmartConfKeys.SMART_FILE_DIFF_MAX_NUM_RECORDS_DEFAULT);
    }

    @Override
    public void run() {
      if (numFileDiffUseless.get() <= maxNumRecords) {
        return;
      }
      try {
        numFileDiffUseless.addAndGet(-metaStore.deleteUselessFileDiff(maxNumRecords));
      } catch (MetaStoreException e) {
        LOG.error("Error occurs when delete useless file diff!", e);
      }
    }
  }
}
