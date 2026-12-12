const form = document.getElementById("keendns-login-form");
const password = document.getElementById("keendns-login-password");
const message = document.getElementById("keendns-login-message");
const submit = form.querySelector("button");

if (location.protocol === "https:" || location.hostname.startsWith("[") || /^[0-9.]+$/.test(location.hostname)) {
  submit.disabled = false;
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    submit.disabled = true;
    message.textContent = "Проверяем доступ…";
    try {
      const response = await fetch("/api/panel/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password: password.value })
      });
      const result = await response.json();
      if (!response.ok) throw new Error(result.message || "Не удалось войти");
      location.replace("/");
    } catch (error) {
      message.textContent = error.message || "Не удалось войти";
      password.focus();
      password.select();
      submit.disabled = false;
    }
  });
} else {
  message.textContent = "Откройте панель по HTTPS-адресу KeenDNS.";
}
