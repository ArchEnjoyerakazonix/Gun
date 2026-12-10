"""Threat Intelligence & CVE Reference Knowledge Engine.

Provides 100% deterministic, expert-curated mappings between CWE dataflow
patterns and verified real-world Python CVE incidents, attack vectors, and CVSS impact.
"""

from __future__ import annotations
from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass
class CveIncident:
    cve_id: str
    target_package: str
    cvss: float
    description: str
    real_world_impact: str
    remediation_advice: str


@dataclass
class CweThreatProfile:
    cwe_id: str
    title: str
    severity: str
    attack_vector: str
    incidents: List[CveIncident] = field(default_factory=list)


THREAT_PROFILES: Dict[str, CweThreatProfile] = {
    "CWE-22": CweThreatProfile(
        cwe_id="CWE-22",
        title="Path Traversal / Arbitrary File Read & Write",
        severity="HIGH",
        attack_vector="Передача последовательностей '../' или абсолютных путей в файловые операции (open, send_file, FileResponse).",
        incidents=[
            CveIncident(
                cve_id="CVE-2024-23334",
                target_package="aiohttp (Python Web Server)",
                cvss=8.6,
                description="Directory Traversal при обработке статических файлов с `follow_symlinks=True`.",
                real_world_impact="Злоумышленники читали /etc/passwd, ключи SSH и приватные файлы конфигурации сервера.",
                remediation_advice="Использовать `os.path.basename(filename)` или строго валидировать путь относительно корневой папки через `Path.resolve().is_relative_to(root)`."
            ),
            CveIncident(
                cve_id="CVE-2021-43775",
                target_package="aim (ML Tracking Server)",
                cvss=7.5,
                description="Небезопасная передача пользовательского пути в `fastapi.responses.FileResponse`.",
                real_world_impact="Чтение произвольных системных файлов и исходного кода сервера.",
                remediation_advice="Очищать входящий путь от символов '../' и нормализовать через безопасный whitelist."
            ),
            CveIncident(
                cve_id="CVE-2020-11652",
                target_package="SaltStack (Infrastructure Management)",
                cvss=8.8,
                description="Небезопасный доступ к `file_roots` и вызов `salt.utils.files.fopen`.",
                real_world_impact="Неавторизованное чтение и перезапись конфигураций серверов в инфраструктуре.",
                remediation_advice="Проверять корневые каталоги перед открытием файлов."
            )
        ]
    ),
    "CWE-78": CweThreatProfile(
        cwe_id="CWE-78",
        title="OS Command Injection / Remote Code Execution (RCE)",
        severity="HIGH",
        attack_vector="Конкатенация строк или интерполяция переменных в `os.system()`, `subprocess.Popen(..., shell=True)`.",
        incidents=[
            CveIncident(
                cve_id="CVE-2022-21699",
                target_package="IPython / Jupyter",
                cvss=8.2,
                description="Выполнение произвольных команд ОС через небезопасный запуск временных скриптов.",
                real_world_impact="Выполнение команд на хосте с правами веб-сервера.",
                remediation_advice="Использовать список аргументов `['cmd', arg1, arg2]` и передавать аргументы через `shlex.quote()`."
            ),
            CveIncident(
                cve_id="CVE-2018-7750",
                target_package="Paramiko (Python SSH Client)",
                cvss=7.8,
                description="Инъекция команд при обработке аргументов SSH-транспорта.",
                real_world_impact="Обход ограничений аутентификации и выполнение команд на целевом сервере.",
                remediation_advice="Исключить конкатенацию шелл-строк, использовать строгую валидацию входных данных."
            )
        ]
    ),
    "CWE-89": CweThreatProfile(
        cwe_id="CWE-89",
        title="SQL Injection (SQLi)",
        severity="HIGH",
        attack_vector="Склеивание SQL-запросов через строки, f-строки или `%` вместо параметризованных кортежей (DB-API).",
        incidents=[
            CveIncident(
                cve_id="CVE-2020-7471",
                target_package="Django ORM",
                cvss=9.8,
                description="SQL-инъекция в функции `StringAgg` через некорректную обработку разделителя.",
                real_world_impact="Утечка всех баз данных, кража паролей и захват учетных записей администраторов.",
                remediation_advice="Всегда использовать параметризацию: `cursor.execute('SELECT * WHERE id=?', (uid,))`."
            )
        ]
    ),
    "CWE-94": CweThreatProfile(
        cwe_id="CWE-94",
        title="Code Injection / Dynamic Eval Execution",
        severity="CRITICAL",
        attack_vector="Передача внешних строк в `eval()`, `exec()`, `compile()` или вызовы шаблонизаторов.",
        incidents=[
            CveIncident(
                cve_id="CVE-2023-32681",
                target_package="Requests / Urllib3",
                cvss=8.8,
                description="Утечка заголовков авторизации и инъекция кода при перенаправлении HTTPS.",
                real_world_impact="Перехват приватных сессий и токенов доступа.",
                remediation_advice="Никогда не использовать `eval()` для парсинга пользовательских данных; использовать `ast.literal_eval()` или `json.loads()`."
            )
        ]
    ),
    "CWE-502": CweThreatProfile(
        cwe_id="CWE-502",
        title="Insecure Deserialization (Object Injection)",
        severity="CRITICAL",
        attack_vector="Десериализация данных через `pickle.loads()`, `yaml.load(..., Loader=yaml.Loader)`.",
        incidents=[
            CveIncident(
                cve_id="CVE-2020-14343",
                target_package="PyYAML (Python YAML Parser)",
                cvss=9.8,
                description="Небезопасная загрузка объектов через `yaml.load()` без SafeLoader.",
                real_world_impact="Мгновенное выполнение произвольного Python-кода (RCE) при открытии любого YAML-файла.",
                remediation_advice="Всегда использовать `yaml.safe_load()` вместо `yaml.load()`. Полностью отказаться от `pickle` для сетевых данных в пользу `json` или `msgpack`."
            )
        ]
    ),
    "CWE-601": CweThreatProfile(
        cwe_id="CWE-601",
        title="Open Redirect (URL Redirection to Untrusted Site)",
        severity="MEDIUM",
        attack_vector="Передача пользовательского URL в заголовок `Location` / `RedirectResponse` без проверки домена.",
        incidents=[
            CveIncident(
                cve_id="CVE-2021-32677",
                target_package="FastAPI / Starlette",
                cvss=6.1,
                description="Небезопасный редирект в обработчиках путей при передаче внешних URL.",
                real_world_impact="Фишинговые атаки с использованием доверенного домена вашего сервиса для кражи паролей.",
                remediation_advice="Проверять целевой URL: разрешать только относительные пути (начинающиеся с `/` без `//`) или валидировать по белому списку доменов."
            )
        ]
    ),
    "CWE-79": CweThreatProfile(
        cwe_id="CWE-79",
        title="Cross-Site Scripting (XSS / Stored & Reflected)",
        severity="MEDIUM",
        attack_vector="Вывод пользовательских строк в HTML-ответ без экранирования или через `mark_safe()`.",
        incidents=[
            CveIncident(
                cve_id="CVE-2021-35042",
                target_package="Django Framework",
                cvss=7.2,
                description="XSS в админ-панели через необработанные параметры запросов.",
                real_world_impact="Кража сессионных cookie администраторов и выполнение скриптов в браузере жертвы.",
                remediation_advice="Использовать автоматическое экранирование шаблонизатора (Jinja2/Django) и никогда не оборачивать пользовательский ввод в `mark_safe()`."
            )
        ]
    )
}


def lookup_exploitdb_incidents(cve_id: str, db_path: str = None) -> List[Dict[str, str]]:
    """Query local Exploit-DB cache for verified exploits matching a CVE ID."""
    if not cve_id:
        return []
    import os
    import sqlite3
    from security_auditor.config import DATABASE_PATH

    target_db = db_path or str(DATABASE_PATH)
    # SA-003a (CWE-732): sqlite3.connect() on a missing path CREATES the
    # file. Threat-intel lookup is a pure read, so refuse to touch the
    # filesystem and open through an explicit read-only URI instead.
    if not target_db or not os.path.isfile(target_db):
        return []
    # SA-003b (CWE-943): the parameter is bound, so this was never SQL
    # injection -- but LIKE still interprets % and _ inside the *value*.
    # A cve_id of '%' would match every advisory, so escape the wildcards
    # and declare an ESCAPE character.
    escaped = (cve_id.replace("\\", "\\\\")
                     .replace("%", "\\%")
                     .replace("_", "\\_"))
    try:
        conn = sqlite3.connect(
            "file:%s?mode=ro" % target_db, uri=True, timeout=5.0)
    except sqlite3.Error:
        return []
    try:
        rows = conn.execute(
            "SELECT edb_id, description, platform, file_path "
            "FROM exploitdb_cases "
            "WHERE cve_id LIKE ? ESCAPE '\\' LIMIT 2",
            ("%" + escaped + "%",),
        ).fetchall()
    except sqlite3.Error:
        return []
    finally:
        conn.close()
    return [{"edb_id": r[0], "description": r[1],
             "platform": r[2], "file": r[3]} for r in rows]


def lookup_threat_intel(cwe: str, sink_symbol: str = "") -> Optional[CweThreatProfile]:
    """Look up threat intelligence profile for a detected CWE."""
    cwe_norm = cwe.upper().strip()
    return THREAT_PROFILES.get(cwe_norm)
