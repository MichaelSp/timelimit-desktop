interface ConnectionStatus {
  registered: boolean;
  serverUrl: string | null;
  lastSyncUnixSeconds: number | null;
  lastError: string | null;
  credentialStorage: "ready" | "unavailable";
}

declare global {
  interface Window {
    __TAURI__?: { core: { invoke<T>(command: string, args?: Record<string, string>): Promise<T> } };
  }
}

const setup = document.getElementById("setup") as HTMLFormElement;
const setupFields = document.getElementById("setup-fields") as HTMLFieldSetElement;
const connected = document.getElementById("connected") as HTMLElement;
const details = document.getElementById("connection-details") as HTMLElement;
const message = document.getElementById("connection-message") as HTMLElement;
const syncButton = document.getElementById("sync") as HTMLButtonElement;

function showMessage(text: string, kind: "success" | "error" | "info"): void {
  message.textContent = text;
  message.dataset.kind = kind;
}

function showStatus(status: ConnectionStatus): void {
  setup.hidden = status.registered;
  connected.hidden = !status.registered;
  if (status.registered) {
    details.textContent = `Server: ${status.serverUrl ?? "unknown"}. ${status.lastSyncUnixSeconds === null ? "No successful sync recorded yet." : `Last successful sync: ${new Date(status.lastSyncUnixSeconds * 1000).toLocaleString()}.`}`;
    if (status.lastError) showMessage(`Device registered, but synchronization reported: ${status.lastError}`, "error");
    else if (status.lastSyncUnixSeconds === null) showMessage("Device registered. Synchronization has not yet been confirmed.", "info");
    else showMessage("Device registered. A server sync has succeeded; rule enforcement is not confirmed by this status.", "success");
  } else if (status.credentialStorage === "unavailable") {
    showMessage("Local credential storage is unavailable. The device may have been added on the server, but its connection could not be restored.", "error");
  } else {
    showMessage("This device is not registered. Enter a server and add-device code to connect.", "info");
  }
}

async function refreshStatus(): Promise<ConnectionStatus> {
  if (!window.__TAURI__) throw new Error("Desktop connection is unavailable.");
  return window.__TAURI__.core.invoke<ConnectionStatus>("get_connection_status");
}

function errorText(error: unknown): string {
  return typeof error === "string" ? error : error instanceof Error ? error.message : "An unexpected error occurred.";
}

async function initialize(): Promise<void> {
  for (let attempt = 0; attempt < 30; attempt++) {
    try { showStatus(await refreshStatus()); return; }
    catch (error) {
      if (errorText(error) !== "Server operation in progress or unavailable." || attempt === 29) {
        showMessage(`Could not check connection: ${errorText(error)}`, "error");
        return;
      }
      await new Promise(resolve => setTimeout(resolve, 1000));
    }
  }
}

setup.addEventListener("submit", async event => {
  event.preventDefault();
  const code = document.getElementById("register-token") as HTMLInputElement;
  const args = {
    serverUrl: (document.getElementById("server-url") as HTMLInputElement).value.trim(),
    registerToken: code.value.trim(),
    deviceName: (document.getElementById("device-name") as HTMLInputElement).value.trim(),
  };
  code.value = "";
  setupFields.disabled = true;
  showMessage("Connecting device…", "info");
  try {
    if (!window.__TAURI__) throw new Error("Desktop connection is unavailable.");
    showStatus(await window.__TAURI__.core.invoke<ConnectionStatus>("register_device", args));
  } catch (error) {
    const reason = errorText(error);
    try {
      const status = await refreshStatus();
      showStatus(status);
      if (status.registered) showMessage(`Device registered, but setup did not finish: ${reason} Use Sync status to retry.`, "error");
      else showMessage(`Could not confirm registration: ${reason} The code may have been consumed; check the parent app before trying another code.`, "error");
    } catch {
      showMessage(`Could not confirm registration: ${reason} Check the parent app before retrying; the code may have been consumed.`, "error");
    }
  } finally { setupFields.disabled = false; }
});

syncButton.addEventListener("click", async () => {
  syncButton.disabled = true;
  showMessage("Syncing device…", "info");
  try {
    if (!window.__TAURI__) throw new Error("Desktop connection is unavailable.");
    showStatus(await window.__TAURI__.core.invoke<ConnectionStatus>("sync_server_status"));
  } catch (error) { showMessage(`Sync failed: ${errorText(error)}`, "error"); }
  finally { syncButton.disabled = false; }
});

void initialize();

export {};
