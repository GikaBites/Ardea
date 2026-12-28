// The live demo: answers everything the console's own scripts ask the server for, from data saved by build.py.
// Loaded in <head>, before the console's scripts, which run unchanged. Nothing is sent to any server.
(function () {
	"use strict";
	const D = window.ARDEA_DEMO;
	const DAY = 86400000;
	const SHIFT = Math.max(0, Date.now() - D.built);        // the sample data moves with the clock: always "today"
	const opened = Date.now();
	const DEMO = (window.ArdeaDemo = { shift: SHIFT, arrival: null, arrived: false });
	const seen = { get: () => { try { return sessionStorage.getItem("dm-arrived"); } catch { return null; } },
		set: () => { try { sessionStorage.setItem("dm-arrived", "1"); } catch { /* storage is off: only the replay is lost */ } } };
	const asked = new URLSearchParams(location.search);    // read now: the console rewrites the address
	DEMO.tour = asked.has("tour");
	DEMO.arrived = Boolean(seen.get()) || asked.has("q");
	const data = () => window.ARDEA_DEMO_ALERTS || { alerts: [], trails: {}, questions: {} };

	// ------------------------------------------------------------------ a small message at the bottom
	let toastTimer;
	function toast(text) {
		let box = document.getElementById("dm-toast");
		if (!box) {
			box = document.createElement("div");
			box.id = "dm-toast";
			box.setAttribute("role", "status");
			document.body.appendChild(box);
		}
		box.textContent = text;
		box.classList.add("is-on");
		clearTimeout(toastTimer);
		toastTimer = setTimeout(() => box.classList.remove("is-on"), 4500);
	}
	DEMO.toast = toast;

	// ------------------------------------------------------------------ dates move with the clock
	const two = (n) => String(n).padStart(2, "0");
	function stamp(ms) {                                   // the console's own format: 28/12/2026 14:05:09
		const d = new Date(ms);
		return `${two(d.getDate())}/${two(d.getMonth() + 1)}/${d.getFullYear()} ${two(d.getHours())}:${two(d.getMinutes())}:${two(d.getSeconds())}`;
	}
	function shiftDates(root) {
		const moveDay = Math.floor(SHIFT / DAY) * DAY;
		const wholeDays = /admin-settings/.test(location.pathname);      // nightly jobs stay nightly
		const local = -new Date().getTimezoneOffset() * 60000;           // the pages were saved in UTC
		const year = new Date(D.built).getUTCFullYear();
		//          28/12/2026        or 28/12    14:05  :09                    – 14:19 (a range)          2026-12-28
		const re = /\b(\d{2})\/(\d{2})(?:\/(\d{4}))?(?: (\d{2}):(\d{2})(?::(\d{2}))?(?: – (\d{2}):(\d{2}))?( UTC)?)?(?![\d/])|\b(\d{4})-(\d{2})-(\d{2})\b/g;
		const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
		for (let n = walker.nextNode(); n; n = walker.nextNode()) {
			if (!/\d/.test(n.data) || /^(SCRIPT|STYLE)$/.test(n.parentNode.nodeName)) continue;
			const text = n.data.replace(re, (all, d, m, y, H, M, S, H2, M2, utc, Y3, M3, D3) => {
				if (Y3) return new Date(Date.UTC(+Y3, M3 - 1, +D3) + moveDay).toISOString().slice(0, 10);
				if (+m < 1 || +m > 12 || +d < 1 || +d > 31) return all;
				let t = Date.UTC(+(y || year), m - 1, +d, +(H || 0), +(M || 0), +(S || 0));
				if (!y && t > D.built + DAY) t = Date.UTC(year - 1, m - 1, +d, +(H || 0), +(M || 0), +(S || 0));
				const move = wholeDays ? moveDay : SHIFT + (utc ? 0 : local);
				const clock = (ms) => new Date(ms).toISOString().slice(11, S ? 19 : 16);
				const s = new Date(t + (H ? move : moveDay));
				return two(s.getUTCDate()) + "/" + two(s.getUTCMonth() + 1) + (y ? "/" + s.getUTCFullYear() : "")
					+ (H ? " " + clock(s) : "") + (H2 ? " – " + clock(Date.UTC(2000, 0, 1, +H2, +M2) + move) : "")
					+ (utc || "");
			});
			if (text !== n.data) n.data = text;
		}
	}

	// ------------------------------------------------------------------ the alert list, filtered as the server does
	const RANGES = { "24h": 24, "7d": 168, "30d": 720 };
	const SEVERITY = ["Critical", "High", "Medium", "Low", "Informational"];
	const VERDICTS = ["True Positive", "Needs Human Review", "Benign Positive", "False Positive"];
	let ready = null;

	function alerts() {
		if (!ready) {
			ready = data().alerts.map((a) => {
				const t = Date.parse(a.timestamp_iso) + SHIFT;
				const alert = { ...a, timestamp_iso: new Date(t).toISOString(), timestamp: stamp(t), _t: t };
				alert._text = (a.alert_id + " " + JSON.stringify(a)).toLowerCase();
				return alert;
			});
			DEMO.arrival = ready[0];                        // the newest alert comes in while you watch
		}
		return DEMO.arrived ? ready : ready.slice(1);
	}

	function list(params, key) {
		return params.getAll(key).flatMap((v) => v.split(",")).map((v) => v.trim()).filter(Boolean);
	}
	function select(params, skipVerdict) {
		let out = alerts();
		const get = (k) => (params.get(k) || "").trim();
		const has = (field, wanted) => (a) => String(a[field] || "").toLowerCase().includes(wanted.toLowerCase());
		if (get("siem")) out = out.filter((a) => a.siem === get("siem"));
		if (RANGES[get("range")]) out = out.filter((a) => a._t >= Date.now() - RANGES[get("range")] * 3600000);
		for (const [key, field] of [["host", "hostname"], ["rule", "rule_name"], ["user", "user"]]) {
			if (get(key)) out = out.filter(has(field, get(key)));
		}
		for (const key of ["verdict", "severity"]) {
			if (key === "verdict" && skipVerdict) continue;
			const inc = list(params, key), exc = list(params, "exclude_" + key);
			if (inc.length) out = out.filter((a) => inc.includes(a[key]));
			if (exc.length) out = out.filter((a) => !exc.includes(a[key]));
		}
		if (get("escalate")) out = out.filter((a) => String(a.should_escalate) === get("escalate"));
		const lo = parseInt(get("min_confidence"), 10), hi = parseInt(get("max_confidence"), 10);
		const q = get("q").toLowerCase();
		const byText = (a) => !q || a._text.includes(q);
		const byScore = (a) => (Number.isNaN(lo) || (a.confidence_score !== null && a.confidence_score >= lo))
			&& (Number.isNaN(hi) || (a.confidence_score !== null && a.confidence_score <= hi));
		const either = get("logic_mode") === "or" && q && !(Number.isNaN(lo) && Number.isNaN(hi));
		out = out.filter((a) => (either ? byText(a) || byScore(a) : byText(a) && byScore(a)));
		const rank = (a) => { const i = SEVERITY.indexOf(a.severity); return i < 0 ? 9 : i; };
		if (get("sort") === "severity") out = [...out].sort((a, b) => rank(a) - rank(b));
		if (get("sort") === "confidence") out = [...out].sort((a, b) => (b.confidence_score || -1) - (a.confidence_score || -1));
		return out;
	}
	function stats(params) {
		const base = select(params, true);
		const verdicts = Object.fromEntries(VERDICTS.map((v) => [v, 0]));
		for (const a of base) verdicts[a.verdict] = (verdicts[a.verdict] || 0) + 1;
		return { total: base.length, verdicts, escalate: base.filter((a) => a.should_escalate).length };
	}

	// ------------------------------------------------------------------ the answers
	function status() {
		const s = Math.floor((Date.now() - opened) / 1000);
		const waiting = DEMO.arrival && !DEMO.arrived;
		const since = (waiting ? 150 : 20) + (s % 200);
		const step = Math.min(8, 1 + Math.floor(since / 32));
		const phase = ["reading the process tree", "checking what is normal", "searching the host's events", "reading logons",
			"thinking"][Math.floor(s / 6) % 5];
		const what = waiting ? `${DEMO.arrival.rule_name} on ${DEMO.arrival.hostname}`
			: "Suspicious Windows Powershell Arguments on srv-app-02";
		return {
			worker: { state: "investigating", level: "ok", text: what, phase, step, max_steps: 8, since,
				progress: Math.min(0.95, since / 230) },
			fetcher: { state: "idle", level: "ok", text: "2 new alerts in the last collection", next_in: 180 - (s % 180),
				progress: (s % 180) / 180 },
			queue: { waiting: 3, ready: 3, later: 0, processing: 1, oldest: 420, eta_minutes: 9 },
			tasks: { state: "idle", text: "Waiting for settings tests and questions" },
		};
	}

	const NO_AI = "This is the demo, so no AI model is running here. In your own Ardea the answer comes from this alert's "
		+ "evidence and new read-only queries, and it cites both.";

	function answer(url, method, body) {
		const p = url.pathname, params = url.searchParams;
		if (p === "/api/status") return status();
		if (p === "/api/alerts") {
			const all = select(params);
			const offset = Math.max(0, parseInt(params.get("offset"), 10) || 0);
			const limit = Math.min(100, Math.max(1, parseInt(params.get("limit"), 10) || 20));
			const page = all.slice(offset, offset + limit);
			return { alerts: page, total: all.length, next_offset: offset + page.length,
				has_more: offset + page.length < all.length, stats: stats(params) };
		}
		const m = p.match(/^\/api\/alerts\/([^/]+)\/(\w+)$/);
		if (!m) return null;
		const id = decodeURIComponent(m[1]);
		const alert = alerts().find((a) => a.alert_id === id) || {};
		switch (m[2]) {
		case "trail": return { alert_id: id, ...(data().trails[id] || { steps: [], feedback: [] }) };
		case "questions": return { questions: data().questions[id] || [] };
		case "ask": {
			const asked = { id: Date.now(), asked_by: "you", question: body.question, status: "done", answer: NO_AI,
				cited: [], new_evidence: [], note: "" };
			(data().questions[id] = data().questions[id] || []).unshift(asked);
			return { id: asked.id };
		}
		case "feedback":
			toast("In your own Ardea this correction is saved, and shown to the AI on similar alerts later.");
			return { ok: true };
		case "retriage":
			toast("In your own Ardea this starts a new investigation of the alert.");
			return { ok: true };
		case "machine": {
			const state = (data().machines || {})[alert.hostname];
			return state ? { state, host: alert.hostname }
				: { state: "unknown", problem: `Elastic Cloud has no machine with Elastic Defend called ${alert.hostname}.` };
		}
		case "isolate":
		case "release": {
			const machines = data().machines || {};
			if (!machines[alert.hostname]) return null;
			machines[alert.hostname] = m[2] === "isolate" ? "isolating" : "releasing";
			setTimeout(() => { machines[alert.hostname] = m[2] === "isolate" ? "isolated" : "not_isolated"; }, 2500);
			toast("In your own Ardea this goes to Elastic Defend. In the demo no real machine is touched.");
			return { ok: true, host: alert.hostname };
		}
		default: return null;
		}
	}

	const realFetch = window.fetch.bind(window);
	window.fetch = function (input, init) {
		const url = new URL(typeof input === "string" ? input : input.url, "https://demo.invalid/");
		if (url.host !== "demo.invalid") return realFetch(input, init);
		let body = {};
		try { body = JSON.parse(init?.body || "{}"); } catch { /* a form */ }
		const found = answer(url, init?.method || "GET", body);
		if (!found) toast("This works in your own Ardea, not in the demo.");
		return Promise.resolve(new Response(JSON.stringify(found || { error: "Not in the demo." }),
			{ status: found ? 200 : 404, headers: { "Content-Type": "application/json" } }));
	};

	// ------------------------------------------------------------------ live updates: one new alert arrives
	class DemoStream extends EventTarget {
		constructor(url) {
			super();
			this.params = new URL(url, "https://demo.invalid/").searchParams;
			this.closed = false;
			DEMO.stream = this;
			setTimeout(() => { if (!this.closed) this.dispatchEvent(new Event("open")); }, 120);
		}
		close() { this.closed = true; }
	}
	window.EventSource = DemoStream;
	DEMO.arrive = function () {
		if (DEMO.arrived || !DEMO.arrival) return;
		DEMO.arrived = true;
		seen.set();
		const now = Date.now();
		Object.assign(DEMO.arrival, { _t: now, timestamp_iso: new Date(now).toISOString(), timestamp: stamp(now) });
		const s = DEMO.stream;
		if (!s || s.closed || !select(s.params).includes(DEMO.arrival)) return;
		s.dispatchEvent(new MessageEvent("alerts", { data: JSON.stringify({ alerts: [DEMO.arrival], stats: stats(s.params) }) }));
	};

	// ------------------------------------------------------------------ addresses, links and forms
	const replaceState = history.replaceState.bind(history);
	history.replaceState = (state, title, url) => {       // the console writes "/?q=…": keep this page's own address
		const q = String(url || "").split("?")[1];
		try { replaceState(state, title, location.pathname + (q ? "?" + q : "")); } catch { /* opened as a file */ }
	};

	function page(target) {
		const u = new URL(target, "https://demo.invalid/");
		const args = [...u.searchParams].filter(([, v]) => v).sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
		const key = u.pathname + (args.length ? "?" + new URLSearchParams(args) : "");
		return D.pages[key] || null;
	}
	function submitted(form) {
		if ((form.getAttribute("method") || "get").toLowerCase() === "get") {
			const args = new URLSearchParams([...new FormData(form)].filter(([, v]) => v));
			const found = page((form.getAttribute("action") || "/") + (args.size ? "?" + args : ""));
			if (found) { location.href = found; return; }
			toast("This filter works in your own Ardea. In the demo, filter on the Alerts page.");
			return;
		}
		toast("This works in your own Ardea. Nothing is changed in the demo.");
	}
	document.addEventListener("submit", (event) => {
		if (event.defaultPrevented) return;
		event.preventDefault();
		submitted(event.target);
	});
	HTMLFormElement.prototype.submit = function () { submitted(this); };
	document.addEventListener("click", (event) => {
		const a = event.target.closest?.("a[href]");
		const href = a?.getAttribute("href");
		if (!a || !(a.dataset.demoOnly || href.startsWith("/"))) return;
		event.preventDefault();                             // links the console's scripts make start with /
		const found = a.dataset.demoOnly ? null : href.startsWith("/?") ? "index.html" + href.slice(1)
			: href.startsWith("/api/alerts.csv") ? "alerts.csv" : page(href);
		if (found) location.href = found;
		else toast("This page is in your own Ardea, not in the demo.");
	});

	document.addEventListener("DOMContentLoaded", () => {
		if (!document.getElementById("ardea-state")) shiftDates(document.body);
	});
})();
