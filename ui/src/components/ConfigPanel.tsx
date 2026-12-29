import { useState, useEffect } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { Config, BridgeStatus, McpPermission, UpdateInfo } from "../types";

interface Props {
  config: Config | null;
  status: BridgeStatus | null;
  loading: boolean;
  onSave: (config: Config) => Promise<void>;
  onRestart: () => Promise<void>;
  appVersion: string;
  /** A newer version is installed and waits for a restart. */
  updateReady: string | null;
  onCheckUpdate: () => Promise<UpdateInfo | null>;
  onInstallUpdate: () => Promise<string | null>;
}

type Section = "account" | "sync" | "ai" | "updates";

export function ConfigPanel({
  config,
  status,
  loading,
  onSave,
  onRestart,
  appVersion,
  updateReady,
  onCheckUpdate,
  onInstallUpdate,
}: Props) {
  const [section, setSection] = useState<Section>("account");
  const [email, setEmail] = useState("");
  const [imapPort, setImapPort] = useState(1143);
  const [smtpPort, setSmtpPort] = useState(1025);
  const [caldavEnabled, setCaldavEnabled] = useState(false);
  const [caldavPort, setCaldavPort] = useState(5232);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [apiUrl, setApiUrl] = useState("https://app.tuta.com");
  const [syncLimit, setSyncLimit] = useState(500);
  const [fetchAll, setFetchAll] = useState(false);
  const [mcpPermission, setMcpPermission] = useState<McpPermission>("disabled");
  const [mcpPort, setMcpPort] = useState(1944);
  const [mcpCopied, setMcpCopied] = useState(false);
  const [saved, setSaved] = useState(false);
  const [autoUpdate, setAutoUpdate] = useState(true);
  const [startAtLogin, setStartAtLogin] = useState(false);
  const [checking, setChecking] = useState(false);
  const [installing, setInstalling] = useState(false);
  const [available, setAvailable] = useState<UpdateInfo | null>(null);
  const [updateMessage, setUpdateMessage] = useState<string | null>(null);

  useEffect(() => {
    if (config) {
      setEmail(config.email);
      setImapPort(config.imap_port);
      setSmtpPort(config.smtp_port);
      setCaldavEnabled(config.caldav_enabled ?? false);
      setCaldavPort(config.caldav_port ?? 5232);
      setApiUrl(config.api_url);
      setFetchAll(config.sync_limit === 0);
      setSyncLimit(config.sync_limit === 0 ? 500 : config.sync_limit);
      setMcpPermission(config.mcp_permission ?? "disabled");
      setMcpPort(config.mcp_port ?? 1944);
      setAutoUpdate(config.auto_update ?? true);
    }
  }, [config]);

  // The system holds this one, not the config file.
  useEffect(() => {
    invoke<boolean>("get_start_at_login")
      .then(setStartAtLogin)
      .catch((e) => setSaveError(String(e)));
  }, []);

  // A refused save describes the values as they were; editing any of them
  // makes that message stale.
  useEffect(() => {
    setSaveError(null);
  }, [email, imapPort, smtpPort, caldavEnabled, caldavPort, apiUrl, syncLimit, fetchAll, mcpPermission, mcpPort, autoUpdate, startAtLogin]);

  const isRunning = status === "Running" || status === "Starting";

  // Same rules as `Config::validate_ports` in the backend: usable ports, all
  // distinct. Two services on one port make the bridge fail to start.
  const portError = (() => {
    const ports: [string, number][] = [
      ["IMAP", imapPort],
      ["SMTP", smtpPort],
    ];
    if (caldavEnabled) ports.push(["CalDAV", caldavPort]);
    if (mcpPermission !== "disabled") ports.push(["MCP", mcpPort]);
    for (const [name, port] of ports) {
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        return `${name} port must be between 1 and 65535`;
      }
    }
    for (let i = 0; i < ports.length; i++) {
      for (let j = i + 1; j < ports.length; j++) {
        if (ports[i][1] === ports[j][1]) {
          return `${ports[i][0]} and ${ports[j][0]} ports must differ`;
        }
      }
    }
    return null;
  })();

  const handleSave = async () => {
    setSaveError(null);
    try {
      await onSave({
        email,
        imap_port: imapPort,
        smtp_port: smtpPort,
        caldav_enabled: caldavEnabled,
        caldav_port: caldavPort,
        api_url: apiUrl,
        sync_limit: fetchAll ? 0 : syncLimit,
        mcp_permission: mcpPermission,
        mcp_port: mcpPort,
        auto_update: autoUpdate,
      });
      await invoke("set_start_at_login", { enabled: startAtLogin });
    } catch (e) {
      setSaveError(String(e));
      return;
    }
    setSaved(true);
    setTimeout(() => setSaved(false), 2000);
  };

  const handleCheckUpdate = async () => {
    setChecking(true);
    setUpdateMessage(null);
    setAvailable(null);
    try {
      const found = await onCheckUpdate();
      if (found) {
        setAvailable(found);
        setUpdateMessage(`TutaBridge ${found.version} is available.`);
      } else {
        setUpdateMessage(`TutaBridge ${appVersion} is up to date.`);
      }
    } catch (e) {
      setUpdateMessage(`Could not check for updates: ${String(e)}`);
    } finally {
      setChecking(false);
    }
  };

  const handleInstallUpdate = async () => {
    setInstalling(true);
    setUpdateMessage(null);
    try {
      const installed = await onInstallUpdate();
      setAvailable(null);
      if (!installed) setUpdateMessage(`TutaBridge ${appVersion} is up to date.`);
    } catch (e) {
      setUpdateMessage(`The update failed: ${String(e)}`);
    } finally {
      setInstalling(false);
    }
  };

  const handleCopyMcpConfig = async () => {
    try {
      const snippet = await invoke<string>("get_mcp_client_config");
      await navigator.clipboard.writeText(snippet);
      setMcpCopied(true);
      setTimeout(() => setMcpCopied(false), 2000);
    } catch {
      /* clipboard denied, ignore */
    }
  };

  return (
    <div className="panel config-panel">
      <nav className="config-subtabs">
        <button
          className={section === "account" ? "active" : ""}
          onClick={() => setSection("account")}
        >
          Account
        </button>
        <button
          className={section === "sync" ? "active" : ""}
          onClick={() => setSection("sync")}
        >
          Sync
        </button>
        <button
          className={section === "ai" ? "active" : ""}
          onClick={() => setSection("ai")}
        >
          AI access
        </button>
        <button
          className={section === "updates" ? "active" : ""}
          onClick={() => setSection("updates")}
        >
          Updates
        </button>
      </nav>

      <div className="config-body">
        {section === "account" && (
          <>
            <div className="form-group">
              <label>Email</label>
              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="your@tuta.com"
              />
            </div>
            <div className="form-row">
              <div className="form-group">
                <label>IMAP Port</label>
                <input
                  type="number"
                  min={1}
                  max={65535}
                  value={imapPort}
                  onChange={(e) => setImapPort(Number(e.target.value))}
                />
              </div>
              <div className="form-group">
                <label>SMTP Port</label>
                <input
                  type="number"
                  min={1}
                  max={65535}
                  value={smtpPort}
                  onChange={(e) => setSmtpPort(Number(e.target.value))}
                />
              </div>
            </div>
            <div className="form-group">
              <label className="checkbox-field">
                <input
                  type="checkbox"
                  checked={caldavEnabled}
                  onChange={(e) => setCaldavEnabled(e.target.checked)}
                />
                <span>Enable Calendar (CalDAV)</span>
              </label>
              <small className="field-hint">
                Expose Tuta calendars over local HTTPS (CalDAV) for Thunderbird
                and other calendar clients.
              </small>
              {caldavEnabled && (
                <input
                  type="number"
                  min={1}
                  max={65535}
                  value={caldavPort}
                  onChange={(e) => setCaldavPort(Number(e.target.value))}
                  placeholder="CalDAV port"
                />
              )}
            </div>
            <div className="form-group">
              <label>API URL</label>
              <input
                type="url"
                value={apiUrl}
                onChange={(e) => setApiUrl(e.target.value)}
              />
            </div>
            <div className="form-group">
              <label className="checkbox-field">
                <input
                  type="checkbox"
                  checked={startAtLogin}
                  onChange={(e) => setStartAtLogin(e.target.checked)}
                />
                <span>Start TutaBridge when I log in</span>
              </label>
              <small className="field-hint">
                It starts in the tray (the menu bar on macOS), without opening
                this window.
              </small>
            </div>
          </>
        )}

        {section === "sync" && (
          <div className="form-group">
            <label>Offline message bodies</label>
            <small className="field-hint">
              Your whole mailbox is always listed and searchable by subject,
              sender and date. This only sets how many recent message{" "}
              <em>bodies</em> are kept ready offline. Older ones load on demand
              when you open them.
            </small>
            <label className="checkbox-field">
              <input
                type="checkbox"
                checked={fetchAll}
                onChange={(e) => setFetchAll(e.target.checked)}
              />
              <span>Keep every message body offline (full local copy)</span>
            </label>
            {fetchAll ? (
              <small className="field-hint">
                Downloads every body. Slowest option, and uses the most disk on
                large accounts.
              </small>
            ) : (
              <input
                type="number"
                min={1}
                value={syncLimit}
                onChange={(e) => setSyncLimit(Math.max(1, Number(e.target.value)))}
                placeholder="Bodies to keep offline (most recent)"
              />
            )}
          </div>
        )}

        {section === "ai" && (
          <div className="form-group">
            <label>AI access (MCP server)</label>
            <small className="field-hint">
              Lets an LLM client (Claude Desktop / Code) <strong>read</strong>{" "}
              this mailbox over a local MCP server. It is strictly read-only and
              can never send, move or delete mail.
            </small>
            <select
              value={mcpPermission}
              onChange={(e) => setMcpPermission(e.target.value as McpPermission)}
            >
              <option value="disabled">Disabled (off)</option>
              <option value="metadata">
                Metadata only (folders, search, headers)
              </option>
              <option value="full">Full read (includes message bodies)</option>
            </select>
            {mcpPermission === "full" && (
              <small className="field-hint">
                ⚠️ The connected LLM can read full message content. Body text is
                untrusted, so a malicious email could try to mislead the model.
                Only enable with a client you trust.
              </small>
            )}
            {mcpPermission !== "disabled" && (
              <>
                <input
                  type="number"
                  min={1}
                  max={65535}
                  value={mcpPort}
                  onChange={(e) => setMcpPort(Number(e.target.value))}
                  placeholder="MCP port (127.0.0.1)"
                />
                <button type="button" className="secondary" onClick={handleCopyMcpConfig}>
                  {mcpCopied ? "Copied!" : "Copy client config"}
                </button>
                <small className="field-hint">
                  Save first, then paste the copied snippet into your MCP
                  client. The server listens on 127.0.0.1 and requires the
                  bridge password as a bearer token.
                </small>
              </>
            )}
          </div>
        )}

        {section === "updates" && (
          <div className="form-group">
            <label>Updates</label>
            <small className="field-hint">Installed version: {appVersion || "…"}</small>
            <label className="checkbox-field">
              <input
                type="checkbox"
                checked={autoUpdate}
                onChange={(e) => setAutoUpdate(e.target.checked)}
              />
              <span>Install updates automatically</span>
            </label>
            <small className="field-hint">
              Looks for a new version on GitHub at startup and every 6 hours,
              downloads it and installs it. The new version runs at the next
              launch, or from the restart banner. On Windows, you start installation
              here because it restarts the app. When this is off,
              TutaBridge never contacts GitHub on its own; you can still check
              here. Every update is signed and checked before it is installed.
            </small>
            {updateReady ? (
              <small className="field-hint">
                TutaBridge {updateReady} is installed. Restart to use it.
              </small>
            ) : (
              <>
                <button
                  type="button"
                  className="secondary"
                  onClick={handleCheckUpdate}
                  disabled={checking || installing}
                >
                  {checking ? "Checking…" : "Check for updates"}
                </button>
                {updateMessage && <small className="field-hint">{updateMessage}</small>}
                {available && (
                  <button
                    type="button"
                    className="primary"
                    onClick={handleInstallUpdate}
                    disabled={installing}
                  >
                    {installing ? "Installing…" : `Install ${available.version}`}
                  </button>
                )}
              </>
            )}
          </div>
        )}
      </div>

      {(portError || saveError) && <p className="error-text">{portError ?? saveError}</p>}

      <div className="form-actions">
        {isRunning && (
          <small className="field-hint config-restart-hint">
            Changes apply after a restart.
          </small>
        )}
        <button className="primary" onClick={handleSave} disabled={loading || !email || !!portError}>
          {saved ? "Saved!" : "Save"}
        </button>
        {isRunning && (
          <button onClick={onRestart} disabled={loading}>
            {loading ? "Restarting…" : "Restart"}
          </button>
        )}
      </div>
    </div>
  );
}
