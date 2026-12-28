"""Strong attack signs found in the alert or the evidence, checked by code, not by the model.

Small local models sometimes write a confident benign story over a clear attack sign. Two levels:
  * strong signs only stop an alert from being closed without a person (the verdict becomes Needs Human
    Review, see verdict_schema.apply_guardrails). They never make a verdict worse.
  * critical signs are patterns that are an attack whatever the story: a web or database server that runs
    discovery commands, writes command output to a temp file, prints marker strings around commands, starts
    a hidden PowerShell or downloads and runs a script. The verdict becomes True Positive, severity at least
    High, and the alert is never given a reused (burst) or suppressed verdict.
Keep both lists short and specific, so routine alerts are not sent to review for nothing.
Sign texts are shown to the model as operator text, so they never contain values copied from the alert
or the evidence (only names from the fixed lists below and counts).
"""
import base64
import re

# Web and database server processes. A shell or a discovery command started by one of them is the
# classic web shell / SQL injection pattern.
SERVER_PROCESSES = {"w3wp.exe", "httpd.exe", "nginx.exe", "php-cgi.exe", "tomcat.exe", "tomcat8.exe",
                    "tomcat9.exe", "tomcat10.exe", "sqlservr.exe"}
# The same servers on Linux. They also start harmless shells (PHP's mail() runs "sh -c sendmail ..."), so there
# only the commands in _LINUX_ATTACK count, never the parent alone.
LINUX_SERVERS = {"php-fpm", "php-cgi", "apache2", "httpd", "nginx", "lighttpd", "postgres", "mysqld", "mariadbd"}
# Windows programs that only ever live in System32 / SysWOW64.
SYSTEM_PROGRAMS = {"lsass.exe", "svchost.exe", "services.exe", "csrss.exe", "smss.exe", "wininit.exe",
                   "winlogon.exe", "lsaiso.exe", "taskhostw.exe", "spoolsv.exe", "dllhost.exe",
                   "runtimebroker.exe", "searchindexer.exe", "conhost.exe"}
_SYSTEM_DIRS = re.compile(r"^([a-z]:|\\device\\harddiskvolume\d+|%systemroot%|\\systemroot)"
                          r"(\\windows)?\\(system32|syswow64|winsxs)\\", re.I)
# A web page that came as an e-mail attachment, opened from the folder where Outlook keeps attachments (old and new
# Outlook). This is how fake login pages arrive. The page itself starts no other program, so it looks harmless.
_MAILED_PAGE = re.compile(r"\\(?:content\.outlook|olk\\attachments)\\[^\n\"]*\.(?:s?html?|xhtml|svg)\b", re.I)
_DRIVE_ONLY = re.compile(r"^[d-z]:\\?$", re.I)          # a removable drive letter, never C:
_ARCHIVE = re.compile(r"\.(zip|7z|rar|tar|gz|bak|pst|sql|mdf|kdbx)\b", re.I)
REMOVABLE_MANY_FILES = 50


# What a web shell does first: who am I, where am I, can I run code (set /a 2+3 prints the sum).
_RECON = re.compile(r"(?<![\w.-])(whoami|systeminfo|ipconfig|nltest|quser|qwinsta|"
                    r"net1?(\.exe)?\s+(user|group|localgroup|view|share|accounts)\b|"
                    r"hostname(\.exe)?(?=\s*($|[&|>)\"]))|set\s+/a\s+\d+\s*[-+*/]\s*\d+)", re.I)
# Command output sent to a file in a temp folder (read back later through the web shell).
_TEMP_REDIRECT = re.compile(r">>?\s*\"?(%+te?mp%+|[a-z]:\\windows\\temp\\|[a-z]:\\users\\[^\\]+\\appdata\\local"
                            r"\\temp\\|/tmp/|/dev/shm/)", re.I)
# A random marker printed around commands, so the attacker's tool can cut the output apart.
_ECHO_MARKER = re.compile(r"\becho\s+(?=[\w-]*\d)(?=[\w-]*[a-z])[\w-]{6,}\s*(&|\)|$)", re.I)
_HIDDEN = re.compile(r"\s[-/]w(i(n(d(o(w(s(t(y(le?)?)?)?)?)?)?)?)?)?\s+h(i(d(d(en?)?)?)?)?\b", re.I)
# Download and run in one go: iex(iwr ...), IEX (New-Object Net.WebClient).DownloadString(...), irm | iex.
_CRADLE = re.compile(
    r"(\biex\b|invoke-expression)[^\n]{0,200}?(\biwr\b|invoke-webrequest|\birm\b|invoke-restmethod|"
    r"downloadstring|downloaddata|net\.webclient|https?://)"
    r"|(\birm\b|invoke-restmethod|\biwr\b|invoke-webrequest|downloadstring)[^\n]{0,200}?\|\s*(iex|invoke-expression)\b",
    re.I)
_ENCODED = re.compile(r"\s[-/]e(n(c(o(d(e(d(c(o(m(m(a(nd?)?)?)?)?)?)?)?)?)?)?)?)?\s+([a-z0-9+/=]{12,})", re.I)
_SCHTASK_CREATE = re.compile(r"schtasks(\.exe)?\"?\s[^\n]*?/create\b", re.I)
_TASK_IN_TEMP = re.compile(r"/tr\s+[\\\"']*[^\n]{0,40}?(\\temp\\|\\appdata\\|\\users\\public\\|%+te?mp%+|%+appdata%+)", re.I)
_TASK_AS_WINDOWS = re.compile(r"/tn\s+[\\\"']*\\?microsoft\\windows\\", re.I)

# The first commands on a hacked Linux server. "sh -c id" counts, "sh -c identify image.jpg" does not.
_LINUX_ATTACK = (
    (re.compile(r"(?:^|[;&|(]|\s-c)\s*[\"']?(?:/usr)?(?:/bin/)?(?:whoami|id|uname\s+-a|cat\s+/etc/(?:passwd|shadow))"
                r"\s*(?=$|[;&|)\"'])", re.I | re.M), "runs discovery commands (id, whoami, uname)"),
    (re.compile(r"\b(?:curl|wget)\b[^\n|]{0,300}\|\s*(?:sudo\s+)?(?:/bin/|/usr/bin/)?(?:ba|da|z|a)?sh\b"
                r"|\b(?:curl|wget)\b[^\n]{0,300}(?:;|&&)\s*(?:chmod\s+\S+|(?:ba|da)?sh)\s+\S*(?:/tmp|/dev/shm)/", re.I),
     "downloads a script from the internet and runs it"),
    (re.compile(r"/dev/(?:tcp|udp)/|\bbash\s+-i\b|\b(?:nc|ncat|netcat)\b[^\n]{0,80}\s-[ec]\b", re.I),
     "opens a remote shell"),
)


def _decoded(command_line: str) -> str:
    """The text of a PowerShell -EncodedCommand (UTF-16LE base64), as far as it can be read."""
    out = []
    for m in _ENCODED.finditer(command_line or ""):
        b64 = m.group(m.lastindex)
        b64 = b64[:len(b64) // 4 * 4]
        try:
            out.append(base64.b64decode(b64).decode("utf-16-le", errors="ignore"))
        except ValueError:
            continue
    return "\n".join(out)


def _name(v) -> str:
    return str(v or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()


def _linux_server(name: str) -> bool:
    return name in LINUX_SERVERS or re.sub(r"[\d.]+$", "", name) in LINUX_SERVERS       # php-fpm8.3 -> php-fpm


def _fields(fields_text: str) -> dict:
    f = {}
    for line in fields_text.splitlines():
        key, sep, value = line.partition(": ")
        if sep:
            f[key] = value
    return f


def _command_text(f: dict) -> str:
    """The command line (with any encoded PowerShell decoded) and the PowerShell script text of the alert."""
    cmd = f.get("process.command_line") or (f.get("process.args") or "").replace(", ", " ")
    return "\n".join(t for t in (cmd, _decoded(cmd), f.get("powershell.file.script_block_text") or "") if t)


def attack_like_command(fields_text: str) -> bool:
    """The command does what attackers do first (discovery, output to a temp file, marker strings, download and
    run), whatever started it. Not a sign by itself (admins run whoami too), but such an alert is always
    investigated on its own, never given a burst's or a suppression's verdict."""
    text = _command_text(_fields(fields_text))
    return any(rx.search(text) for rx in (_RECON, _TEMP_REDIRECT, _ECHO_MARKER, _CRADLE))


def critical_from_alert(fields_text: str, server_ancestor: str | None = None) -> list[str]:
    """Critical signs: a web or database server (the parent, or server_ancestor found further up the process
    tree) running a command that only an attacker runs from there. Also any download-and-run cradle that a
    server started."""
    f = _fields(fields_text)
    server = _name(f.get("process.parent.name") or f.get("process.parent.executable"))
    server = server if server in SERVER_PROCESSES or _linux_server(server) else (server_ancestor or "")
    if not server:
        return []
    text = _command_text(f)
    checks = ((_RECON, "runs discovery commands (whoami, hostname, ipconfig, net, set /a)"),
              (_TEMP_REDIRECT, "writes command output to a temp folder"),
              (_ECHO_MARKER, "prints marker strings around its commands"),
              (_HIDDEN, "starts PowerShell with a hidden window"),
              (_CRADLE, "downloads a script from the internet and runs it"),
              (_SCHTASK_CREATE, "creates a scheduled task"))
    found = [what for rx, what in (_LINUX_ATTACK if _linux_server(server) else checks) if rx.search(text)]
    if not found:
        return []
    return [f"the web/database server process {server} {', '.join(found[:3])}: this is how a web shell is used"]


def from_alert(fields_text: str) -> list[str]:
    """Signs in the alert's own fields ("key: value" lines from alert_context)."""
    f = _fields(fields_text)
    signs = []
    parent = _name(f.get("process.parent.name") or f.get("process.parent.executable"))
    if parent in SERVER_PROCESSES:
        signs.append(f"started by the web/database server process {parent}")
    name, exe = _name(f.get("process.name")), f.get("process.executable", "")
    if name in SYSTEM_PROGRAMS and exe and not _SYSTEM_DIRS.match(exe):
        signs.append(f"{name} runs outside the Windows system folder (process.executable)")
    text = _command_text(f)
    if _MAILED_PAGE.search(text):
        signs.append("a web page that came as an e-mail attachment was opened: this is how fake login pages arrive")
    if _CRADLE.search(text):
        signs.append("the command downloads a script from the internet and runs it at once")
    if _SCHTASK_CREATE.search(text) and _TASK_IN_TEMP.search(text):
        signs.append("a scheduled task is created that runs a program from a temp or user folder")
    if _SCHTASK_CREATE.search(text) and _TASK_AS_WINDOWS.search(text):
        signs.append("schtasks.exe creates a task inside the Windows system task folder (\\Microsoft\\Windows\\), "
                     "where Windows' own tasks live")
    return signs


def server_in_tree(tool: str, result) -> str | None:
    """The web/database server process found among the ancestors in a process tree result, if any."""
    if tool != "get_process_tree" or not isinstance(result, dict):
        return None
    for a in result.get("ancestors_oldest_last") or []:
        n = _name(a.get("process.name") if isinstance(a, dict) else None)
        if n in SERVER_PROCESSES or _linux_server(n):
            return n
    return None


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
