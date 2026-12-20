interface ConnectionStatus {
  registered: boolean;
}

interface CategoryDashboard {
  categories: {
    id: string;
    name: string;
    used_millis: number | null;
    remaining_millis: number | null;
  }[];
}

declare global {
  interface Window {
    __TAURI__?: { core: { invoke<T>(command: string, args?: Record<string, string>): Promise<T> } };
  }
}

const setup = document.getElementById("setup") as HTMLFormElement;
const setupFields = document.getElementById("setup-fields") as HTMLFieldSetElement;
const setupError = document.getElementById("setup-error") as HTMLParagraphElement;
const connectionMessage = document.getElementById("connection-message") as HTMLParagraphElement;
const connectionRetry = document.getElementById("connection-retry") as HTMLButtonElement;
const dashboard = document.getElementById("dashboard") as HTMLElement;
const dashboardMessage = document.getElementById("dashboard-message") as HTMLParagraphElement;
const categoryList = document.getElementById("category-list") as HTMLUListElement;
const refreshButton = document.getElementById("refresh") as HTMLButtonElement;

function formatDuration(millis: number, roundUp: boolean): string {
  const minutes = (roundUp ? Math.ceil : Math.floor)(Math.max(0, millis) / 60_000);
  const hours = Math.floor(minutes / 60);
  const remainder = minutes % 60;
  if (hours === 0) return `${remainder} min`;
  return remainder === 0 ? `${hours} hr` : `${hours} hr ${remainder} min`;
}

function renderCategories(data: CategoryDashboard): void {
  categoryList.replaceChildren();
  for (const category of data.categories) {
    const item = document.createElement("li");
    const name = document.createElement("h3");
    name.textContent = category.name;
    const usage = document.createElement("p");
    const remaining = category.remaining_millis === null
      ? "No time limits"
      : `${formatDuration(category.remaining_millis, true)} remaining`;
    const used = category.used_millis === null
      ? "Usage unavailable"
      : `${formatDuration(category.used_millis, false)} used`;
    usage.textContent = `${used} · ${remaining}`;
    item.append(name, usage);
    categoryList.append(item);
  }
  dashboardMessage.textContent = data.categories.length === 0 ? "No categories available." : "";
}

async function refresh(): Promise<void> {
  setup.hidden = true;
  dashboard.hidden = true;
  connectionRetry.hidden = true;
  connectionMessage.textContent = "Checking connection…";
  refreshButton.disabled = true;

  try {
    if (!window.__TAURI__) throw new Error("The desktop service is unavailable.");
    const status = await window.__TAURI__.core.invoke<ConnectionStatus>("get_connection_status");
    connectionMessage.textContent = "";
    if (!status.registered) {
      setup.hidden = false;
      return;
    }

    dashboard.hidden = false;
    categoryList.replaceChildren();
    dashboardMessage.textContent = "Loading categories…";
    try {
      const data = await window.__TAURI__.core.invoke<CategoryDashboard>("get_category_dashboard");
      renderCategories(data);
    } catch (error) {
      const message = typeof error === "string" ? error : error instanceof Error ? error.message : "Please try again.";
      dashboardMessage.textContent = `Unable to load categories: ${message}`;
    }
  } catch (error) {
    const message = typeof error === "string" ? error : error instanceof Error ? error.message : "Please try again.";
    connectionMessage.textContent = `Unable to check connection: ${message}`;
    connectionRetry.hidden = false;
  } finally {
    refreshButton.disabled = false;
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
  setupError.textContent = "";
  setupFields.disabled = true;
  try {
    if (!window.__TAURI__) throw new Error("The desktop service is unavailable.");
    await window.__TAURI__.core.invoke<ConnectionStatus>("register_device", args);
    await refresh();
  } catch (error) {
    const message = typeof error === "string" ? error : error instanceof Error ? error.message : "Please try again.";
    setupError.textContent = `Unable to connect device: ${message}`;
  } finally {
    setupFields.disabled = false;
  }
});

connectionRetry.addEventListener("click", () => { void refresh(); });
refreshButton.addEventListener("click", () => { void refresh(); });
void refresh();

export {};
