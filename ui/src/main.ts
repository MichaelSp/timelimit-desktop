declare global {
  interface Window {
    __TAURI__?: { core: { invoke(command: "register_device", args: Record<string, string>): Promise<unknown> } };
  }
}

const setup = document.getElementById("setup") as HTMLFormElement;
const setupFields = document.getElementById("setup-fields") as HTMLFieldSetElement;

setup.addEventListener("submit", event => {
  event.preventDefault();
  const code = document.getElementById("register-token") as HTMLInputElement;
  const args = {
    serverUrl: (document.getElementById("server-url") as HTMLInputElement).value.trim(),
    registerToken: code.value.trim(),
    deviceName: (document.getElementById("device-name") as HTMLInputElement).value.trim(),
  };
  code.value = "";
  setupFields.disabled = true;
  if (window.__TAURI__) {
    void window.__TAURI__.core.invoke("register_device", args).finally(() => {
      setupFields.disabled = false;
    });
  } else {
    setupFields.disabled = false;
  }
});

export {};
