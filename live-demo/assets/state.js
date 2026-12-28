// The alert list opened with filters in the address (index.html?q=…): the server would have put them in the page.
(function () {
	"use strict";
	const node = document.getElementById("ardea-state");
	const state = JSON.parse(node.textContent);
	const params = new URLSearchParams(location.search);
	const f = state.filters;
	for (const key of ["q", "siem", "escalate", "min_confidence", "max_confidence", "range", "sort", "host", "rule", "user"]) {
		if (params.get(key)) f[key] = params.get(key);
	}
	for (const key of ["verdict", "severity"]) {
		f.includes[key] = params.getAll(key);
		f.excludes[key] = params.getAll("exclude_" + key);
	}
	for (const [id, key] of [["q", "q"], ["f-host", "host"], ["f-rule", "rule"], ["f-user", "user"], ["sort", "sort"], ["siem", "siem"]]) {
		const field = document.getElementById(id);
		if (field && f[key]) field.value = f[key];
	}
	node.textContent = JSON.stringify(state);
})();
