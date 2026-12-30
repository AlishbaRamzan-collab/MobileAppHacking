(function () {
  const STORAGE_KEY = "apptester_theme_pref";
  const greetingEl = document.getElementById("greeting-heading");
  const nameInput = document.getElementById("nameInput");
  const form = document.getElementById("greetingForm");
  const resetBtn = document.getElementById("resetBtn");
  const activeThemeLabel = document.getElementById("activeThemeLabel");
  const themeButtons = document.querySelectorAll(".chip[data-theme]");
  const mediaQuery = window.matchMedia("(prefers-color-scheme: dark)");

  function updateGreeting(name) {
    const clean = (name || "").trim() || "Android";
    greetingEl.textContent = `Hello ${clean}!`;
  }

  function applyTheme(mode) {
    const resolved = mode === "system" ? (mediaQuery.matches ? "dark" : "light") : mode;
    document.documentElement.setAttribute("data-resolved-theme", resolved);
    activeThemeLabel.textContent =
      mode === "system" ? `System (${resolved})` : mode[0].toUpperCase() + mode.slice(1);

    themeButtons.forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.theme === mode);
    });
  }

  const savedTheme = localStorage.getItem(STORAGE_KEY) || "system";
  applyTheme(savedTheme);

  mediaQuery.addEventListener("change", () => {
    const current = localStorage.getItem(STORAGE_KEY) || "system";
    if (current === "system") {
      applyTheme("system");
    }
  });

  themeButtons.forEach((btn) => {
    btn.addEventListener("click", () => {
      const mode = btn.dataset.theme || "system";
      localStorage.setItem(STORAGE_KEY, mode);
      applyTheme(mode);
    });
  });

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    updateGreeting(nameInput.value);
  });

  nameInput.addEventListener("input", () => {
    updateGreeting(nameInput.value);
  });

  resetBtn.addEventListener("click", () => {
    nameInput.value = "Android";
    updateGreeting("Android");
  });
})();
