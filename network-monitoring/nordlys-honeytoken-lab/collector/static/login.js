"use strict";
const TOKEN_KEY = "nls_session";
const MIN_SPIN_MS = 650;
function $(sel, root = document) {
    const el = root.querySelector(sel);
    if (!el)
        throw new Error(`missing element ${sel}`);
    return el;
}
function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}
const store = {
    get() {
        try {
            return sessionStorage.getItem(TOKEN_KEY);
        }
        catch {
            return null;
        }
    },
    set(token) {
        try {
            sessionStorage.setItem(TOKEN_KEY, token);
        }
        catch {
        }
    },
    clear() {
        try {
            sessionStorage.removeItem(TOKEN_KEY);
        }
        catch {
        }
    },
};
let memoryToken = null;
async function api(path, init = {}) {
    const headers = new Headers(init.headers);
    headers.set("Accept", "application/json");
    const token = memoryToken !== null && memoryToken !== void 0 ? memoryToken : store.get();
    if (token)
        headers.set("Authorization", `Bearer ${token}`);
    const res = await fetch(path, { ...init, headers, credentials: "same-origin" });
    let body = null;
    try {
        body = (await res.json());
    }
    catch {
        body = null;
    }
    return { status: res.status, ok: res.ok, body };
}
function describeError(r) {
    var _a, _b, _c;
    const b = (_a = r.body) !== null && _a !== void 0 ? _a : {};
    if (b.error && b.detail)
        return `${b.error} (${b.detail})`;
    return (_c = (_b = b.error) !== null && _b !== void 0 ? _b : b.message) !== null && _c !== void 0 ? _c : `HTTP ${r.status}`;
}
function setError(box, message) {
    box.textContent = message !== null && message !== void 0 ? message : "";
    box.hidden = message === null;
}
function shake(el) {
    el.classList.remove("shake");
    void el.offsetWidth;
    el.classList.add("shake");
}
function initPasswordToggle(input, toggle) {
    toggle.addEventListener("click", () => {
        const show = input.type === "password";
        input.type = show ? "text" : "password";
        toggle.setAttribute("aria-pressed", String(show));
        toggle.setAttribute("aria-label", show ? "Hide password" : "Show password");
        input.focus();
    });
}
function initCapsLockHint(input, hint) {
    const update = (e) => {
        var _a;
        hint.hidden = !((_a = e.getModifierState) === null || _a === void 0 ? void 0 : _a.call(e, "CapsLock"));
    };
    input.addEventListener("keydown", update);
    input.addEventListener("keyup", update);
    input.addEventListener("blur", () => (hint.hidden = true));
}
async function submitLogin(form, card, button, errorBox) {
    var _a, _b;
    var _c, _d, _e;
    const data = new FormData(form);
    const username = String((_c = data.get("username")) !== null && _c !== void 0 ? _c : "").trim();
    const password = String((_d = data.get("password")) !== null && _d !== void 0 ? _d : "");
    if (!username || !password) {
        setError(errorBox, "Enter your username and password.");
        shake(card);
        return;
    }
    setError(errorBox, null);
    button.disabled = true;
    button.classList.add("loading");
    const started = performance.now();
    try {
        const r = await api("/api/v1/auth/login", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ username, password }),
        });
        const elapsed = performance.now() - started;
        if (elapsed < MIN_SPIN_MS)
            await sleep(MIN_SPIN_MS - elapsed);
        if (r.ok && ((_a = r.body) === null || _a === void 0 ? void 0 : _a.token)) {
            memoryToken = r.body.token;
            store.set(r.body.token);
            card.classList.add("success");
            await sleep(350);
            showConsole((_e = (_b = r.body.user) === null || _b === void 0 ? void 0 : _b.username) !== null && _e !== void 0 ? _e : username);
            return;
        }
        setError(errorBox, r.status === 401 ? "Invalid credentials" : `Sign-in failed (${describeError(r)}). Try again later.`);
        shake(card);
        const pw = form.elements.namedItem("password");
        if (pw instanceof HTMLInputElement) {
            pw.value = "";
            pw.focus();
        }
    }
    catch {
        setError(errorBox, "Can't reach the server. Check your connection.");
        shake(card);
    }
    finally {
        button.disabled = false;
        button.classList.remove("loading");
    }
}
function signOut() {
    void api("/api/v1/auth/logout", { method: "POST" }).catch(() => undefined);
    memoryToken = null;
    store.clear();
    window.location.replace(window.location.pathname);
}
function setNotice(text) {
    const notice = document.querySelector("[data-notice]");
    if (!notice)
        return;
    notice.textContent = text !== null && text !== void 0 ? text : "";
    notice.hidden = text === null;
}
async function loadTiles() {
    var _a;
    var _b;
    const tiles = Array.from(document.querySelectorAll("[data-endpoint]"));
    const results = await Promise.all(tiles.map(async (tile) => {
        var _a;
        try {
            return { tile, r: await api((_a = tile.dataset.endpoint) !== null && _a !== void 0 ? _a : "") };
        }
        catch {
            return { tile, r: { status: 0, ok: false, body: null } };
        }
    }));
    let firstError = null;
    for (const { tile, r } of results) {
        if (r.status === 401)
            return signOut();
        const value = tile.querySelector(".v");
        tile.classList.add("loaded");
        if (r.ok && value) {
            value.textContent = String((_b = (_a = r.body) === null || _a === void 0 ? void 0 : _a.value) !== null && _b !== void 0 ? _b : "—");
            continue;
        }
        tile.classList.add("denied");
        const err = document.createElement("div");
        err.className = "err";
        err.textContent = r.status === 403 ? "No access" : "Unavailable";
        tile.appendChild(err);
        firstError !== null && firstError !== void 0 ? firstError : (firstError = describeError(r));
    }
    if (firstError)
        setNotice(`Some modules could not be loaded: ${firstError}. Ask IT to update your role.`);
}
async function openModule(link) {
    var _a, _b, _c;
    document.querySelectorAll(".nav a").forEach((a) => a.classList.remove("on"));
    link.classList.add("on");
    const module = (_a = link.dataset.module) !== null && _a !== void 0 ? _a : "overview";
    const title = document.querySelector("[data-title]");
    if (title)
        title.textContent = (_b = link.dataset.label) !== null && _b !== void 0 ? _b : module;
    const overview = document.querySelector("[data-overview]");
    if (module === "overview") {
        if (overview)
            overview.hidden = false;
        return loadTiles();
    }
    if (overview)
        overview.hidden = true;
    setNotice("Loading…");
    try {
        const r = await api(`/api/v1/${module}`);
        if (r.status === 401)
            return signOut();
        setNotice(r.ok ? null : `${(_c = link.dataset.label) !== null && _c !== void 0 ? _c : module}: ${describeError(r)}. Ask IT to update your role.`);
    }
    catch {
        setNotice("Can't reach the server. Check your connection.");
    }
}
function showConsole(username) {
    var _a;
    const tpl = $("#console-tpl");
    const view = tpl.content.cloneNode(true);
    view.querySelectorAll("[data-user]").forEach((el) => (el.textContent = username));
    view.querySelectorAll("[data-initial]").forEach((el) => { var _a; return (el.textContent = ((_a = username[0]) !== null && _a !== void 0 ? _a : "A").toUpperCase()); });
    document.body.replaceChildren(view);
    document.title = "Dashboard · Nordlys Operations Console";
    document.querySelectorAll(".nav a[data-module]").forEach((link) => link.addEventListener("click", (e) => {
        e.preventDefault();
        void openModule(link);
    }));
    (_a = document.querySelector("[data-signout]")) === null || _a === void 0 ? void 0 : _a.addEventListener("click", (e) => {
        e.preventDefault();
        signOut();
    });
    void loadTiles();
}
async function resumeSession() {
    var _a;
    if (!store.get())
        return false;
    try {
        const r = await api("/api/v1/me");
        if (r.ok && ((_a = r.body) === null || _a === void 0 ? void 0 : _a.username)) {
            showConsole(r.body.username);
            return true;
        }
    }
    catch {
    }
    store.clear();
    return false;
}
function initLogin() {
    const form = $("#login-form");
    const card = $(".card");
    const button = $("#signin");
    const errorBox = $("#login-error");
    const password = $("#password");
    initPasswordToggle(password, $("#toggle-password"));
    initCapsLockHint(password, $("#caps-hint"));
    card.addEventListener("animationend", () => card.classList.remove("shake"));
    form.addEventListener("submit", (e) => {
        e.preventDefault();
        void submitLogin(form, card, button, errorBox);
    });
    const year = document.getElementById("year");
    if (year)
        year.textContent = String(new Date().getFullYear());
    document.documentElement.classList.add("js");
}
async function init() {
    if (document.getElementById("login-form")) {
        initLogin();
        await resumeSession();
    }
}
if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => void init());
}
else {
    void init();
}
