// Fills in this server's own address and shows whether it is up. Reads only /healthz; no visitor data.
"use strict";
document.addEventListener("DOMContentLoaded", async () => {
  document.querySelectorAll(".js-origin").forEach((el) => (el.textContent = location.origin));
  const st = document.getElementById("status"), txt = document.getElementById("status-text");
  try {
    const r = await fetch("/healthz", { cache: "no-store" });
    const ok = r.ok && (await r.json()).ok;
    st.classList.add(ok ? "up" : "down");
    txt.textContent = ok ? "online · accepting agents" : "degraded";
  } catch (e) {
    st.classList.add("down");
    txt.textContent = "offline";
  }
});
