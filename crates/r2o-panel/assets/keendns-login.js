const form = document.getElementById("keendns-login-form");
const password = document.getElementById("keendns-login-password");
const message = document.getElementById("keendns-login-message");
const submit = form.querySelector("button");

async function enableLogin() {
  if (location.protocol !== "https:") {
    message.textContent = "HTTP не шифрует ключ. Используйте VPN или HTTPS.";
    if (location.hostname !== "localhost" && !location.hostname.startsWith("[") && !/^[0-9.]+$/.test(location.hostname)) {
      try {
        const response = await fetch("/api/status", { cache: "no-store", redirect: "error" });
        if (response.status !== 401 || response.headers.get("X-R2O-Panel") !== "key") {
          message.textContent = "Для входа по паролю KeenDNS нужен HTTPS.";
          return;
        }
      } catch {
        message.textContent = "Не удалось проверить режим входа. Обновите страницу.";
        return;
      }
    }
  }
  submit.disabled = false;
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    submit.disabled = true;
    message.textContent = "Проверяем доступ…";
    try {
      const response = await fetch("/api/panel/login", {
        method: "POST", cache: "no-store", redirect: "error",
        headers: { "Content-Type": "application/json", "X-R2O-Origin": location.origin },
        body: JSON.stringify({ password: password.value })
      });
      const result = await response.json();
      if (!response.ok) throw new Error(result.message || "Не удалось войти");
      password.value = "";
      location.reload();
    } catch (error) {
      message.textContent = error.message || "Не удалось войти";
      password.focus();
      password.select();
      submit.disabled = false;
    }
  });
}
enableLogin();
