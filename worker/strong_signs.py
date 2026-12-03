"""Strong attack signs found in the alert or the evidence, checked by code, not by the model.

Small local models sometimes write a confident benign story over a clear attack sign. These checks
cannot make a verdict worse: they only stop an alert from being closed without a person (the verdict
becomes Needs Human Review, see verdict_schema.apply_guardrails). Keep the list short and specific, so
routine alerts are not sent to review for nothing.
Sign texts are shown to the model as operator text, so they never contain values copied from the alert
or the evidence (only names from the fixed lists below and counts).
"""
import re

# Web and database server processes. A shell or a discovery command started by one of them is the
# classic web shell / SQL injection pattern.
SERVER_PROCESSES = {"w3wp.exe", "httpd.exe", "nginx.exe", "php-cgi.exe", "tomcat.exe", "tomcat8.exe",
                    "tomcat9.exe", "tomcat10.exe", "sqlservr.exe"}
# Windows programs that only ever live in System32 / SysWOW64.
SYSTEM_PROGRAMS = {"lsass.exe", "svchost.exe", "services.exe", "csrss.exe", "smss.exe", "wininit.exe",
                   "winlogon.exe", "lsaiso.exe", "taskhostw.exe", "spoolsv.exe", "dllhost.exe",
                   "runtimebroker.exe", "searchindexer.exe", "conhost.exe"}
_SYSTEM_DIRS = re.compile(r"^([a-z]:|\\device\\harddiskvolume\d+|%systemroot%|\\systemroot)"
                          r"(\\windows)?\\(system32|syswow64|winsxs)\\", re.I)
_DRIVE_ONLY = re.compile(r"^[d-z]:\\?$", re.I)          # a removable drive letter, never C:
_ARCHIVE = re.compile(r"\.(zip|7z|rar|tar|gz|bak|pst|sql|mdf|kdbx)\b", re.I)
REMOVABLE_MANY_FILES = 50


def _name(v) -> str:
    return str(v or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()


def from_alert(fields_text: str) -> list[str]:
    """Signs in the alert's own fields ("key: value" lines from alert_context)."""
    f = {}
    for line in fields_text.splitlines():
        key, sep, value = line.partition(": ")
        if sep:
            f[key] = value
    signs = []
    parent = _name(f.get("process.parent.name") or f.get("process.parent.executable"))
    if parent in SERVER_PROCESSES:
        signs.append(f"started by the web/database server process {parent}")
    name, exe = _name(f.get("process.name")), f.get("process.executable", "")
    if name in SYSTEM_PROGRAMS and exe and not _SYSTEM_DIRS.match(exe):
        signs.append(f"{name} runs outside the Windows system folder (process.executable)")
    return signs


def from_tool_result(tool: str, args: dict, result) -> list[str]:
    """Signs in one tool result (the plain dict a SIEM tool returned)."""
    if not isinstance(result, dict):
        return []
    signs = []
    if tool == "get_process_tree":
        for a in result.get("ancestors_oldest_last") or []:
            n = _name(a.get("process.name") if isinstance(a, dict) else None)
            if n in SERVER_PROCESSES:
                signs.append(f"the process chain includes the web/database server process {n}")
                break
    if (tool == "search_host_events" and args.get("category") == "file"
            and _DRIVE_ONLY.match(str(args.get("path_prefix") or ""))):
        # file writes on a newly connected removable drive (the removable-device playbook)
        total = result.get("total_events") or 0
        archives = [p.get("file.path") for p in result.get("patterns") or []
                    if isinstance(p, dict) and _ARCHIVE.search(str(p.get("file.path") or ""))]
        if total >= REMOVABLE_MANY_FILES:
            signs.append(f"{int(total)} files were written to the removable drive")
        elif archives:
            signs.append("archive, backup or database files were written to the removable drive")
    return signs
