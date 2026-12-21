// Nordlys Operations Console frontend.
// Login: POST /api/v1/auth/login (JSON) -> bearer token kept in sessionStorage.
// Console: built from <template id="console-tpl">, loads its data from /api/v1/*.
// Without JS the plain <form method=post> to /admin still works.
// Build: cd collector/frontend && tsc   (writes ../static/login.js, which the collector inlines)

const TOKEN_KEY = "nls_session";
const MIN_SPIN_MS = 650;

interface ApiResult<T = Record<string, unknown>> {
  status: number;
  ok: boolean;
  body: T | null;
}

interface LoginResponse {
  token: string;
  token_type: string;
  user: { username: string; role: string };
}

interface ApiError {
  error?: string;
  detail?: string;
  message?: string;
}

// ---------- helpers ----------
function $<T extends HTMLElement>(sel: string, root: ParentNode = document): T {
  const el = root.querySelector<T>(sel);
  if (!el) throw new Error(`missing element ${sel}`);
  return el;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

const store = {
  get(): string | null {
    try {
      return sessionStorage.getItem(TOKEN_KEY);
    } catch {
      return null;
    }
  },
  set(token: string): void {
    try {
      sessionStorage.setItem(TOKEN_KEY, token);
    } catch {
      /* private mode: session lasts until reload */
    }
  },
  clear(): void {
    try {
      sessionStorage.removeItem(TOKEN_KEY);
    } catch {
      /* ignore */
    }
  },
};

let memoryToken: string | null = null;

async function api<T = Record<string, unknown>>(path: string, init: RequestInit = {}): Promise<ApiResult<T>> {
  const headers = new Headers(init.headers);
  headers.set("Accept", "application/json");
  const token = memoryToken ?? store.get();
  if (token) headers.set("Authorization", `Bearer ${token}`);
  const res = await fetch(path, { ...init, headers, credentials: "same-origin" });
  let body: T | null = null;
  try {
    body = (await res.json()) as T;
  } catch {
    body = null;
  }
  return { status: res.status, ok: res.ok, body };
}

function describeError(r: ApiResult<ApiError>): string {
  const b = r.body ?? {};
  if (b.error && b.detail) return `${b.error} (${b.detail})`;
  return b.error ?? b.message ?? `HTTP ${r.status}`;
}

// ---------- login view ----------
function setError(box: HTMLElement, message: string | null): void {
  box.textContent = message ?? "";
  box.hidden = message === null;
}

function shake(el: HTMLElement): void {
  el.classList.remove("shake");
  void el.offsetWidth; // restart the CSS animation
  el.classList.add("shake");
}

function initPasswordToggle(input: HTMLInputElement, toggle: HTMLButtonElement): void {
  toggle.addEventListener("click", () => {
    const show = input.type === "password";
    input.type = show ? "text" : "password";
    toggle.setAttribute("aria-pressed", String(show));
    toggle.setAttribute("aria-label", show ? "Hide password" : "Show password");
    input.focus();
  });
}

function initCapsLockHint(input: HTMLInputElement, hint: HTMLElement): void {
  const update = (e: KeyboardEvent): void => {
    hint.hidden = !e.getModifierState?.("CapsLock");
  };
  input.addEventListener("keydown", update);
  input.addEventListener("keyup", update);
  input.addEventListener("blur", () => (hint.hidden = true));
}

async function submitLogin(form: HTMLFormElement, card: HTMLElement, button: HTMLButtonElement, errorBox: HTMLElement): Promise<void> {
  const data = new FormData(form);
  const username = String(data.get("username") ?? "").trim();
  const password = String(data.get("password") ?? "");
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
    const r = await api<LoginResponse & ApiError>("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
    });
    const elapsed = performance.now() - started;
    if (elapsed < MIN_SPIN_MS) await sleep(MIN_SPIN_MS - elapsed);

    if (r.ok && r.body?.token) {
      memoryToken = r.body.token;
      store.set(r.body.token);
      card.classList.add("success");
      await sleep(350);
      showConsole(r.body.user?.username ?? username);
      return;
    }
    setError(errorBox, r.status === 401 ? "Invalid credentials" : `Sign-in failed (${describeError(r)}). Try again later.`);
    shake(card);
    const pw = form.elements.namedItem("password");
    if (pw instanceof HTMLInputElement) {
      pw.value = "";
      pw.focus();
    }
  } catch {
    setError(errorBox, "Can't reach the server. Check your connection.");
    shake(card);
  } finally {
    button.disabled = false;
    button.classList.remove("loading");
  }
}

// ---------- console view ----------
function signOut(): void {
  void api("/api/v1/auth/logout", { method: "POST" }).catch(() => undefined);
  memoryToken = null;
  store.clear();
  window.location.replace(window.location.pathname);
}

function setNotice(text: string | null): void {
  const notice = document.querySelector<HTMLElement>("[data-notice]");
  if (!notice) return;
  notice.textContent = text ?? "";
  notice.hidden = text === null;
}

async function loadTiles(): Promise<void> {
  const tiles = Array.from(document.querySelectorAll<HTMLElement>("[data-endpoint]"));
  const results = await Promise.all(
    tiles.map(async (tile) => {
      try {
        return { tile, r: await api<ApiError & { value?: unknown }>(tile.dataset.endpoint ?? "") };
      } catch {
        return { tile, r: { status: 0, ok: false, body: null } as ApiResult<ApiError & { value?: unknown }> };
      }
    }),
  );
  let firstError: string | null = null;
  for (const { tile, r } of results) {
    if (r.status === 401) return signOut(); // session expired (e.g. server restarted)
    const value = tile.querySelector<HTMLElement>(".v");
    tile.classList.add("loaded");
    if (r.ok && value) {
      value.textContent = String(r.body?.value ?? "—");
      continue;
    }
    tile.classList.add("denied");
    const err = document.createElement("div");
    err.className = "err";
    err.textContent = r.status === 403 ? "No access" : "Unavailable";
    tile.appendChild(err);
    firstError ??= describeError(r);
  }
  if (firstError) setNotice(`Some modules could not be loaded: ${firstError}. Ask IT to update your role.`);
}

async function openModule(link: HTMLAnchorElement): Promise<void> {
  document.querySelectorAll(".nav a").forEach((a) => a.classList.remove("on"));
  link.classList.add("on");
  const module = link.dataset.module ?? "overview";
  const title = document.querySelector<HTMLElement>("[data-title]");
  if (title) title.textContent = link.dataset.label ?? module;
  const overview = document.querySelector<HTMLElement>("[data-overview]");
  if (module === "overview") {
    if (overview) overview.hidden = false;
    return loadTiles();
  }
  if (overview) overview.hidden = true;
  setNotice("Loading…");
  try {
    const r = await api<ApiError>(`/api/v1/${module}`);
    if (r.status === 401) return signOut();
    setNotice(r.ok ? null : `${link.dataset.label ?? module}: ${describeError(r)}. Ask IT to update your role.`);
  } catch {
    setNotice("Can't reach the server. Check your connection.");
  }
}

function showConsole(username: string): void {
  const tpl = $<HTMLTemplateElement>("#console-tpl");
  const view = tpl.content.cloneNode(true) as DocumentFragment;
  view.querySelectorAll<HTMLElement>("[data-user]").forEach((el) => (el.textContent = username));
  view.querySelectorAll<HTMLElement>("[data-initial]").forEach((el) => (el.textContent = (username[0] ?? "A").toUpperCase()));
  document.body.replaceChildren(view);
  document.title = "Dashboard · Nordlys Operations Console";

  document.querySelectorAll<HTMLAnchorElement>(".nav a[data-module]").forEach((link) =>
    link.addEventListener("click", (e) => {
      e.preventDefault();
      void openModule(link);
    }),
  );
  document.querySelector("[data-signout]")?.addEventListener("click", (e) => {
    e.preventDefault();
    signOut();
  });
  void loadTiles();
}

// ---------- boot ----------
async function resumeSession(): Promise<boolean> {
  if (!store.get()) return false;
  try {
    const r = await api<{ username?: string }>("/api/v1/me");
    if (r.ok && r.body?.username) {
      showConsole(r.body.username);
      return true;
    }
  } catch {
    /* fall through to login */
  }
  store.clear();
  return false;
}

function initLogin(): void {
  const form = $<HTMLFormElement>("#login-form");
  const card = $<HTMLElement>(".card");
  const button = $<HTMLButtonElement>("#signin");
  const errorBox = $<HTMLElement>("#login-error");
  const password = $<HTMLInputElement>("#password");

  initPasswordToggle(password, $<HTMLButtonElement>("#toggle-password"));
  initCapsLockHint(password, $<HTMLElement>("#caps-hint"));
  card.addEventListener("animationend", () => card.classList.remove("shake"));

  form.addEventListener("submit", (e) => {
    e.preventDefault();
    void submitLogin(form, card, button, errorBox);
  });

  const year = document.getElementById("year");
  if (year) year.textContent = String(new Date().getFullYear());
  document.documentElement.classList.add("js");
}

async function init(): Promise<void> {
  if (document.getElementById("login-form")) {
    initLogin();
    await resumeSession();
  }
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", () => void init());
} else {
  void init();
}
