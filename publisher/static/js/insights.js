(function () {
	"use strict";
	for (const field of document.querySelectorAll("[data-autosubmit]")) {
		field.addEventListener("change", () => {
			const form = field.form;
			// a chosen month replaces the rolling range, and the other way round
			if (field.name === "month" && field.value) form.querySelector("[name=range]")?.setAttribute("disabled", "");
			if (field.name === "range") form.querySelector("[name=month]")?.setAttribute("disabled", "");
			form.submit();
		});
	}
	document.querySelector("[data-print]")?.addEventListener("click", () => window.print());
	for (const all of document.querySelectorAll("[data-select-all]")) {    // tick or untick every row
		all.addEventListener("change", () => {
			for (const box of document.querySelectorAll(`input[type=checkbox][name="${all.dataset.selectAll}"]`)) box.checked = all.checked;
		});
	}
	for (const btn of document.querySelectorAll("[data-copy-target]")) {
		btn.addEventListener("click", () => {
			const field = document.getElementById(btn.dataset.copyTarget);
			if (!field) return;
			const done = () => { const old = btn.textContent; btn.textContent = "Copied"; setTimeout(() => { btn.textContent = old; }, 1200); };
			try { navigator.clipboard.writeText(field.value).then(done, () => { field.select(); }); } catch (e) { field.select(); }
		});
	}
	// Copy buttons. navigator.clipboard only works over HTTPS or on localhost, so fall back to a hidden text box.
	function copyText(text) {
		if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(text);
		return new Promise((resolve, reject) => {
			const box = document.createElement("textarea");
			box.value = text;
			box.setAttribute("readonly", "");
			box.style.position = "fixed";
			box.style.opacity = "0";
			document.body.appendChild(box);
			box.select();
			let ok = false;
			try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
			box.remove();
			if (ok) resolve(); else reject(new Error("copy failed"));
		});
	}
	document.addEventListener("click", (event) => {
		const btn = event.target.closest("[data-copy]");
		if (!btn) return;
		const old = btn.textContent;
		copyText(btn.dataset.copy).then(
			() => { btn.textContent = "Copied"; },
			() => { btn.textContent = "Select the text and copy it by hand"; },
		).finally(() => window.setTimeout(() => { btn.textContent = old; }, 1500));
	});
	// "Filter this table" boxes: hide the rows that don't contain the text
	for (const input of document.querySelectorAll("[data-table-filter]")) {
		const table = document.getElementById(input.dataset.tableFilter);
		if (!table) continue;
		input.addEventListener("input", () => {
			const wanted = input.value.trim().toLowerCase();
			for (const row of table.tBodies[0]?.rows || []) {
				row.hidden = Boolean(wanted) && !row.textContent.toLowerCase().includes(wanted);
			}
		});
	}
})();
