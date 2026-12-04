// Theme: "system" follows the OS; "light" and "dark" are saved in this browser.
import { signal } from "./signal.js";

const mq = matchMedia("(prefers-color-scheme: light)");
export const theme = signal(localStorage.getItem("gripen-theme") || "system");

function apply() {
  const t = theme.get();
  document.documentElement.dataset.theme = t === "system" ? (mq.matches ? "light" : "dark") : t;
}
mq.addEventListener("change", apply);
apply();

const order = ["system", "light", "dark"];
export function nextTheme() {
  const t = order[(order.indexOf(theme.get()) + 1) % order.length];
  t === "system" ? localStorage.removeItem("gripen-theme") : localStorage.setItem("gripen-theme", t);
  theme.set(t);
  apply();
}
