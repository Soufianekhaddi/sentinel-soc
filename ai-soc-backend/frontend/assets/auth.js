const form = document.querySelector("#authForm");
const error = document.querySelector("#formError");
const submit = form.querySelector(".submit");
const isSignup = location.pathname === "/signup";

function csrfToken() {
  return document.cookie.split("; ").find((item) => item.startsWith("sentinel_csrf="))?.split("=")[1] || "";
}

function showError(message) {
  error.textContent = message;
  error.hidden = false;
}

document.querySelector("#togglePassword").addEventListener("click", (event) => {
  const input = document.querySelector("#password");
  const visible = input.type === "text";
  input.type = visible ? "password" : "text";
  event.currentTarget.textContent = visible ? "Afficher" : "Masquer";
});

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  error.hidden = true;
  submit.disabled = true;
  const username = document.querySelector("#username").value.trim();
  const password = document.querySelector("#password").value;
  const confirmation = document.querySelector("#confirmation")?.value;
  const payload = isSignup ? { username, password, confirmation } : { username, password };

  try {
    const response = await fetch(isSignup ? "/api/auth/signup" : "/api/auth/login", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": decodeURIComponent(csrfToken()) },
      body: JSON.stringify(payload),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.detail || "Échec de la requête");
    if (isSignup) {
      showError("Compte créé. Vous pouvez maintenant vous connecter.");
      error.classList.add("success");
      setTimeout(() => { location.href = "/login"; }, 900);
    } else {
      location.href = "/";
    }
  } catch (failure) {
    showError(failure.message);
  } finally {
    submit.disabled = false;
  }
});
