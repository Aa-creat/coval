import React, { useCallback, useEffect, useState } from "react";
import type {
  CovalBridge,
  CovalStatusSnapshot,
  VfsConflictPolicy,
  VfsEntry,
  VfsReadTextResult,
} from "../bridge/types";

interface DriveTabProps {
  bridge: CovalBridge;
  snapshot: CovalStatusSnapshot;
  onSnapshotChange: (next: CovalStatusSnapshot) => void;
  formatBytes: (bytes: number) => string;
}

export function DriveTab({
  bridge,
  snapshot,
  onSnapshotChange,
  formatBytes,
}: DriveTabProps) {
  const [currentPath, setCurrentPath] = useState("");
  const [entries, setEntries] = useState<VfsEntry[]>([]);
  const [selectedFile, setSelectedFile] = useState<VfsReadTextResult | null>(null);
  const [newFolderName, setNewFolderName] = useState("");
  const [fileName, setFileName] = useState("phase2-notes.md");
  const [fileBody, setFileBody] = useState("");
  const [conflictPolicy, setConflictPolicy] = useState<VfsConflictPolicy>("rename");
  const [feedback, setFeedback] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const loadDir = useCallback(
    async (targetPath: string) => {
      try {
        const list = await bridge.vfsListDir(targetPath);
        setEntries(list);
        setCurrentPath(targetPath);
        setErrorMsg(null);
      } catch (err) {
        setErrorMsg(err instanceof Error ? err.message : String(err));
      }
    },
    [bridge],
  );

  useEffect(() => {
    void loadDir("");
  }, [loadDir]);

  const segments = currentPath ? currentPath.split("/") : [];

  const handleOpenEntry = async (entry: VfsEntry) => {
    if (entry.isDir) {
      setSelectedFile(null);
      await loadDir(entry.path);
      return;
    }
    try {
      const readRes = await bridge.vfsReadText(entry.path);
      setSelectedFile(readRes);
      setFileName(entry.name);
      setFileBody(readRes.content);
      setFeedback(`已读取 ${entry.path}（ETag: ${readRes.etag}）`);
      setErrorMsg(null);
      onSnapshotChange(await bridge.getSnapshot());
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const handleCreateDir = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = newFolderName.trim();
    if (!trimmed) return;
    const fullPath = currentPath ? `${currentPath}/${trimmed}` : trimmed;
    try {
      await bridge.vfsCreateDir(fullPath);
      setNewFolderName("");
      setFeedback(`已创建文件夹 ${fullPath}`);
      setErrorMsg(null);
      await loadDir(currentPath);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const handleWriteFile = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmedName = fileName.trim();
    if (!trimmedName) return;
    const fullPath = currentPath ? `${currentPath}/${trimmedName}` : trimmedName;
    try {
      const res = await bridge.vfsWriteText(fullPath, fileBody, null, conflictPolicy);
      setFeedback(
        res.conflictRenamed
          ? `检测到并发冲突，已自动另存为冲突安全副本：${res.resolvedPath}`
          : `已写入 ${res.resolvedPath}（${formatBytes(res.entry.sizeBytes)}）`,
      );
      setErrorMsg(null);
      await loadDir(currentPath);
      onSnapshotChange(await bridge.getSnapshot());
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const handleDelete = async (entry: VfsEntry) => {
    try {
      await bridge.vfsDelete(entry.path);
      if (selectedFile?.path === entry.path) {
        setSelectedFile(null);
      }
      setFeedback(`已删除 ${entry.path}`);
      setErrorMsg(null);
      await loadDir(currentPath);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const mount = snapshot.vfsMount;
  const cache = snapshot.vfsCacheStats;

  return (
    <section className="row-list">
      <div className="card">
        <div className="card-title">
          <span>手机文件盘符挂载 · core-vfs（WinFsp 优先 / 本地 WebDAV 零驱动回退）</span>
          <span className={`pill ${mount.active ? "good" : "warn"}`}>
            {mount.active
              ? mount.backend === "win_fsp"
                ? `已挂载 ${mount.driveLetter}\\ (WinFsp)`
                : "已挂载 · 本地环回 WebDAV"
              : "未挂载"}
          </span>
        </div>
        <div className="row-between">
          <div className="muted">
            {mount.active
              ? `挂载点：${mount.mountPoint} · 128 KiB 顺序预读 + 5s 元数据 TTL 缓存`
              : mount.fallbackReason ?? "点击挂载将优先尝试 WinFsp P:\\，不可用时自动切换本地 WebDAV"}
          </div>
          <div className="badges">
            <button
              type="button"
              className="btn primary"
              onClick={async () => onSnapshotChange(await bridge.vfsToggleMount(true))}
            >
              {mount.active ? "卸载盘符" : "一键挂载（WinFsp / WebDAV）"}
            </button>
          </div>
        </div>
        <div className="badges">
          <span className="pill">
            WinFsp 运行时：{mount.winfspRuntimeDetected ? "已检测" : "未安装（使用 WebDAV 回退）"}
          </span>
          <span className="pill accent">
            元数据缓存命中：{cache.metadataHits} / 未命中：{cache.metadataMisses}
          </span>
          <span className="pill accent">
            128 KiB 预读命中：{cache.readAheadHits} / 未命中：{cache.readAheadMisses}
          </span>
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <div className="card-title">
            <span>手机目录浏览器</span>
            <span className="muted">{entries.length} 项</span>
          </div>

          <div className="breadcrumbs" aria-label="目录路径">
            <button type="button" className="crumb-btn" onClick={() => void loadDir("")}>
              手机根目录
            </button>
            {segments.map((seg, idx) => {
              const target = segments.slice(0, idx + 1).join("/");
              return (
                <React.Fragment key={target}>
                  <span className="muted">/</span>
                  <button type="button" className="crumb-btn" onClick={() => void loadDir(target)}>
                    {seg}
                  </button>
                </React.Fragment>
              );
            })}
          </div>

          <form className="row-between" onSubmit={handleCreateDir}>
            <input
              className="input"
              aria-label="新建目录名称"
              placeholder="新建文件夹名称…"
              value={newFolderName}
              onChange={(e) => setNewFolderName(e.target.value)}
            />
            <button type="submit" className="btn">
              新建目录
            </button>
          </form>

          <div className="row-list">
            {entries.length === 0 ? (
              <div className="muted">当前目录为空</div>
            ) : (
              entries.map((entry) => (
                <div key={entry.path} className="row-item">
                  <div className="row-between">
                    <button
                      type="button"
                      className="link-btn"
                      onClick={() => void handleOpenEntry(entry)}
                    >
                      {entry.isDir ? `📁 ${entry.name}` : `📄 ${entry.name}`}
                    </button>
                    <div className="badges">
                      <span className="muted">
                        {entry.isDir ? "文件夹" : formatBytes(entry.sizeBytes)}
                      </span>
                      <button
                        type="button"
                        className="btn danger"
                        onClick={() => void handleDelete(entry)}
                      >
                        删除
                      </button>
                    </div>
                  </div>
                  <div className="muted">
                    {entry.mimeType} · ETag: {entry.etag}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        <div className="card">
          <div className="card-title">冲突安全写入与文件内容预览</div>
          {feedback && <div className="pill good">{feedback}</div>}
          {errorMsg && <div className="pill warn">{errorMsg}</div>}

          <form className="row-list" onSubmit={handleWriteFile}>
            <div className="row-between">
              <input
                className="input"
                aria-label="VFS 文件名"
                placeholder="文件名（如 notes.txt）"
                value={fileName}
                onChange={(e) => setFileName(e.target.value)}
              />
              <select
                className="select"
                aria-label="冲突处理策略"
                value={conflictPolicy}
                onChange={(e) => setConflictPolicy(e.target.value as VfsConflictPolicy)}
              >
                <option value="rename">冲突时另存副本 (Safe)</option>
                <option value="overwrite">直接覆盖</option>
                <option value="fail">冲突时拒绝写入</option>
              </select>
            </div>
            <textarea
              className="textarea"
              aria-label="VFS 文件内容"
              rows={5}
              placeholder="输入文本内容，写入当前手机目录…"
              value={fileBody}
              onChange={(e) => setFileBody(e.target.value)}
            />
            <div className="row-between">
              <span className="muted">
                目标路径：{currentPath ? `${currentPath}/${fileName || "..."}` : fileName || "..."}
              </span>
              <button type="submit" className="btn primary">
                写入手机目录
              </button>
            </div>
          </form>

          {selectedFile && (
            <div className="row-item">
              <div className="row-between">
                <strong>当前预览：{selectedFile.path}</strong>
                <span className="muted">{formatBytes(selectedFile.sizeBytes)}</span>
              </div>
              <pre className="code-preview">{selectedFile.content}</pre>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
