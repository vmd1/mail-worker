// ==UserScript==
// @name         vmd1 mail-worker for Gmail
// @namespace    https://github.com/vmd1/mail-worker
// @version      1.0.0
// @description  Adds Block sender / Block domain / Unblock / Kill alias buttons to open Gmail messages, backed by the mail-worker API.
// @match        https://mail.google.com/*
// @grant        GM_xmlhttpRequest
// @grant        GM_getValue
// @grant        GM_setValue
// @grant        GM_registerMenuCommand
// @connect      api.vmd1.dev
// @run-at       document-idle
// ==/UserScript==

(function () {
  "use strict";

  // Gmail's DOM is not a public API: these selectors can break when Google ships changes.
  // Everything is best-effort and fails quietly (no buttons) rather than touching the page.
  const SEL = {
    subject: "h2.hP",
    message: ".adn",
    sender: "span.gD[email]",
    recipients: "span.g2[email], span[data-hovercard-id].g2",
  };
  const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

  const cfg = () => ({
    base: GM_getValue("base", "https://api.vmd1.dev/v1/mail").replace(/\/$/, ""),
    token: GM_getValue("token", ""),
    // Only addresses on these domains get the "Kill alias" button.
    domains: GM_getValue("domains", "vmd1.dev").split(",").map((d) => d.trim().toLowerCase()).filter(Boolean),
  });

  GM_registerMenuCommand("mail-worker: set API token", () => {
    const t = prompt("API token (Worker secret API_TOKEN):", "");
    if (t !== null) GM_setValue("token", t.trim());
  });
  GM_registerMenuCommand("mail-worker: set base URL", () => {
    const b = prompt("Worker base URL:", cfg().base);
    if (b) GM_setValue("base", b.trim());
  });
  GM_registerMenuCommand("mail-worker: set alias domains (comma separated)", () => {
    const d = prompt("Domains whose addresses can be killed:", cfg().domains.join(","));
    if (d !== null) GM_setValue("domains", d);
  });

  function call(path, method, body) {
    const { base, token } = cfg();
    return new Promise((resolve, reject) => {
      if (!token) return reject(new Error("No API token set (Tampermonkey menu → mail-worker: set API token)"));
      GM_xmlhttpRequest({
        url: base + path,
        method,
        headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
        data: body ? JSON.stringify(body) : undefined,
        timeout: 10000,
        onload: (r) => {
          let json = {};
          try { json = JSON.parse(r.responseText); } catch { /* non-JSON error body */ }
          r.status >= 200 && r.status < 300 ? resolve(json) : reject(new Error(json.error || "HTTP " + r.status));
        },
        onerror: () => reject(new Error("Network error")),
        ontimeout: () => reject(new Error("Timed out")),
      });
    });
  }

  function toast(text, bad) {
    const el = document.createElement("div");
    el.textContent = text; // textContent only: never inject page-derived strings as HTML
    el.style.cssText =
      "position:fixed;bottom:24px;left:50%;transform:translateX(-50%);z-index:99999;padding:10px 16px;border-radius:6px;font:14px sans-serif;color:#fff;background:" +
      (bad ? "#b3261e" : "#1e6b34");
    document.body.appendChild(el);
    setTimeout(() => el.remove(), 3500);
  }

  function context() {
    const messages = document.querySelectorAll(SEL.message);
    const last = messages[messages.length - 1];
    if (!last) return null;
    const sender = (last.querySelector(SEL.sender)?.getAttribute("email") || "").toLowerCase();
    if (!EMAIL.test(sender)) return null;
    const { domains } = cfg();
    const alias = [...last.querySelectorAll(SEL.recipients)]
      .map((n) => (n.getAttribute("email") || n.getAttribute("data-hovercard-id") || "").toLowerCase())
      .find((a) => EMAIL.test(a) && domains.some((d) => a.endsWith("@" + d)));
    return { sender, domain: sender.split("@")[1], alias };
  }

  function button(label, title, onClick, danger) {
    const b = document.createElement("button");
    b.textContent = label;
    b.title = title;
    b.type = "button";
    b.style.cssText =
      "margin-right:6px;padding:2px 10px;border-radius:12px;cursor:pointer;font:12px sans-serif;border:1px solid " +
      (danger ? "#d93025;color:#d93025" : "#5f6368;color:#3c4043") +
      ";background:#fff";
    b.addEventListener("click", async (e) => {
      e.preventDefault();
      e.stopPropagation();
      b.disabled = true;
      try {
        toast(await onClick());
      } catch (err) {
        toast(err.message, true);
      } finally {
        b.disabled = false;
      }
    });
    return b;
  }

  function render() {
    const subject = document.querySelector(SEL.subject);
    if (!subject) return;
    const ctx = context();
    const host = subject.parentElement;
    if (!host) return;
    const existing = host.querySelector("[data-vmd1]");
    // Rebuild when the open message changes (different sender/alias).
    const key = ctx ? ctx.sender + "|" + (ctx.alias || "") : "";
    if (existing && existing.getAttribute("data-vmd1") === key) return;
    existing?.remove();
    if (!ctx) return;

    const bar = document.createElement("div");
    bar.setAttribute("data-vmd1", key);
    bar.style.cssText = "margin:6px 0";
    bar.append(
      button("Block sender", "Block " + ctx.sender, async () => {
        await call("/api/block", "POST", { target: ctx.sender, reason: "Blocked from Gmail" });
        return "Blocked " + ctx.sender;
      }, true),
      button("Block domain", "Block everything from " + ctx.domain, async () => {
        if (!confirm("Block all mail from " + ctx.domain + " (and subdomains)?")) return "Cancelled";
        await call("/api/block", "POST", { target: "*@" + ctx.domain, reason: "Domain blocked from Gmail" });
        return "Blocked " + ctx.domain;
      }, true),
      button("Unblock", "Remove the block for " + ctx.sender, async () => {
        await call("/api/unblock", "POST", { target: ctx.sender });
        return "Unblocked " + ctx.sender;
      }),
    );
    if (ctx.alias) {
      bar.append(
        button("Kill alias", "Reject all future mail to " + ctx.alias, async () => {
          if (!confirm("Reject all future mail to " + ctx.alias + "?")) return "Cancelled";
          await call("/api/kill", "POST", { recipient: ctx.alias });
          return "Killed " + ctx.alias;
        }, true),
        button("Revive alias", "Allow mail to " + ctx.alias + " again", async () => {
          await call("/api/revive", "POST", { recipient: ctx.alias });
          return "Revived " + ctx.alias;
        }),
      );
    }
    host.appendChild(bar);
  }

  let scheduled = false;
  new MutationObserver(() => {
    if (scheduled) return;
    scheduled = true;
    setTimeout(() => { scheduled = false; render(); }, 400);
  }).observe(document.body, { childList: true, subtree: true });
})();
